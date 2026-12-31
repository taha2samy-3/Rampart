package workflow

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/automation"
	"rampart/internal/crosstool"
	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// CrossToolStore keeps what a DedupPolicy put aside (PostgreSQL; the in-memory store has no policies).
type CrossToolStore interface {
	store.Store
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	LockTrack(ctx context.Context, tenantID, assetID uuid.UUID, track string) error
	CorrelatedGroups(ctx context.Context, tenantID uuid.UUID, keys []string) (map[string][]crosstool.Member, error)
	SaveCrossTool(ctx context.Context, tenantID uuid.UUID, fs []*domain.Finding) error
	UnsettledGroups(ctx context.Context, tenantID uuid.UUID, all bool) ([]store.CorrelatedTrack, error)
	DedupState(ctx context.Context, tenantID uuid.UUID) (string, time.Time, error)
	SaveDedupState(ctx context.Context, tenantID uuid.UUID, hash string, at time.Time) error
}

const (
	// crossToolActor puts findings aside and gives them back.
	crossToolActor = "system:dedup-policy"
	// crossToolRecheck is how often all the groups of a tenant are looked at. A scan looks at its own at once.
	crossToolRecheck = time.Hour
)

// CrossToolPolicy is the DedupPolicy of a tenant: its own, the first by name, or else the cluster's.
func CrossToolPolicy(ctx context.Context, st interface {
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
}, tenantID uuid.UUID) (p crosstool.CrossTool, ref string, err error) {
	objs, err := st.ListPoliciesByKind(ctx, tenantID, crosstool.Kind)
	if err != nil {
		return p, "", fmt.Errorf("reading the dedup policies: %w", err)
	}
	slices.SortFunc(objs, func(a, b domain.StoredPolicyObject) int { // the tenant's before the cluster's
		return cmp.Or(-cmp.Compare(a.Origin, b.Origin), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	for _, o := range objs {
		if !o.InForce {
			continue
		}
		sp, err := crosstool.Parse(o.Spec)
		if err != nil { // stored by a version that accepted it. Another policy is not what was asked for, and off would undo what is there
			return p, "", fmt.Errorf("the dedup policy %s in force cannot be read: %w", o.Name, err)
		}
		return sp.CrossTool, automation.Ref(o.Origin, o.Namespace, o.Name), nil
	}
	return p, "", nil
}

// Settle makes one finding stand for each group. It runs in the caller's transaction, after LockTrack. known are findings the caller holds:
// they are changed with the stored ones, so that what the caller does next sees them as they are.
func (s *Service) Settle(ctx context.Context, st CrossToolStore, tenantID uuid.UUID, p crosstool.CrossTool, keys []string, known []*domain.Finding) error {
	groups, err := st.CorrelatedGroups(ctx, tenantID, keys)
	if err != nil {
		return fmt.Errorf("reading what several tools report: %w", err)
	}
	mine := make(map[uuid.UUID]*domain.Finding, len(known))
	for _, f := range known {
		mine[f.ID] = f
	}
	now := s.now()
	var changed []*domain.Finding
	back := map[uuid.UUID][]*domain.Finding{} // by application, to be scored
	var events []*domain.FindingEvent
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		for _, c := range crosstool.Plan(p, groups[key]) {
			f := c.Finding
			if f.PutAside() && c.Of != nil { // another one stands for it now; it is as closed as it was
				f.DuplicateOfID = c.Of
				changed = append(changed, f)
				continue
			}
			from := f.State
			note := "another tool reports the same issue"
			if c.Of != nil {
				r := domain.ResolutionDuplicate
				f.PreviousState, f.State, f.CrossTool, f.DuplicateOfID, f.Resolution, f.ResolvedAt = f.State, domain.StateDuplicate, domain.CrossToolAside, c.Of, &r, &now
				f.StateReason = note
			} else {
				note = "no other finding stands for it any more"
				f.State = f.PreviousState
				if !f.State.IsActive() {
					f.State = domain.StateOpen
				}
				f.PreviousState, f.CrossTool, f.DuplicateOfID, f.Resolution, f.ResolvedAt, f.StateReason = "", "", nil, nil, nil, ""
				back[f.ApplicationID] = append(back[f.ApplicationID], f)
			}
			fromJSON, _ := json.Marshal(from)
			toJSON, _ := json.Marshal(f.State)
			events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: f.ID, At: now, Actor: crossToolActor, Type: "state_changed", From: fromJSON, To: toJSON, Note: note})
			changed = append(changed, f)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	if s.scorer != nil { // the score of a duplicate is not kept up to date
		for app, fs := range back {
			if err := s.scorer.ScoreBatch(ctx, tenantID, app, fs); err != nil {
				return fmt.Errorf("scoring what is no duplicate any more: %w", err)
			}
		}
	}
	if err := st.SaveCrossTool(ctx, tenantID, changed); err != nil {
		return err
	}
	for _, fs := range back { // the ticket of what stood for it may be closed with that one
		asked, err := RequestTickets(ctx, st, tenantID, fs, now)
		if err != nil {
			return err
		}
		events = append(events, asked...)
	}
	for _, f := range changed {
		if m := mine[f.ID]; m != nil {
			m.State, m.PreviousState, m.CrossTool, m.DuplicateOfID, m.StateReason = f.State, f.PreviousState, f.CrossTool, f.DuplicateOfID, f.StateReason
			m.Resolution, m.ResolvedAt, m.Version = f.Resolution, f.ResolvedAt, f.Version
		}
	}
	return st.RecordFindingEvents(ctx, tenantID, events)
}

// SyncCrossTool looks at the groups of a tenant that no scan looks at: all of them when the policy changed, and now and then; and at once those
// whose first finding a person closed.
func (s *Service) SyncCrossTool(ctx context.Context, tenantID uuid.UUID) error {
	st, ok := s.store.(CrossToolStore)
	if !ok {
		return nil
	}
	p, _, err := CrossToolPolicy(ctx, st, tenantID)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:8])
	last, at, err := st.DedupState(ctx, tenantID)
	if err != nil {
		return err
	}
	now := s.now()
	all := last != hash || p.Enabled && now.Sub(at) >= crossToolRecheck
	tracks, err := st.UnsettledGroups(ctx, tenantID, all)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tracks {
		for keys := range slices.Chunk(t.Keys, 200) {
			err := s.store.InTenantTx(ctx, tenantID, func(tx store.Store) error {
				ct := tx.(CrossToolStore)
				if err := ct.LockTrack(ctx, tenantID, t.AssetID, t.Track); err != nil {
					return err
				}
				return s.Settle(ctx, ct, tenantID, p, keys, nil)
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("asset %s, track %s: %w", t.AssetID, t.Track, err))
			}
		}
	}
	if len(errs) > 0 || !all {
		return errors.Join(errs...)
	}
	return st.SaveDedupState(ctx, tenantID, hash, now)
}

// RunCrossToolSync brings the groups of every tenant in line with its DedupPolicy, on one replica at a time.
func RunCrossToolSync(ctx context.Context, svc *Service, sys store.Store, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	lister, ok := sys.(interface {
		TenantsWithDedup(ctx context.Context) ([]uuid.UUID, error)
	})
	if !ok {
		return
	}
	task := schedule.Task{ID: schedule.Dedup, Lock: 0x52414d50_44454455, Every: interval, Pool: pool, Log: log} // "RAMPDEDU"
	task.Loop(ctx, func(ctx context.Context) {
		tenants, err := lister.TenantsWithDedup(ctx)
		if err != nil {
			log.Warn("dedup policies: listing tenants failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		for _, t := range tenants {
			if err := svc.SyncCrossTool(ctx, t); err != nil {
				log.Warn("what several tools report was not all brought in line with the dedup policy; the next round tries again", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			}
		}
	})
}

// RequestTickets reserves the tickets of the findings that are in the band of the tracker's policy (docs/09, D25, D29, D66, D281). It gives
// the events for the timeline, of those that had none reserved. The reservation is all that happens here: the ticket sweeper calls the tracker
// (D70), because a slow tracker must not hold a transaction open, and a failed call must be tried again. Without a time the events are of when
// each finding was last seen.
func RequestTickets(ctx context.Context, st interface {
	ReserveAction(ctx context.Context, tenantID, policyID, findingID uuid.UUID, action string) (bool, error)
}, tenantID uuid.UUID, fs []*domain.Finding, at time.Time) ([]*domain.FindingEvent, error) {
	band := domain.SeverityCritical
	policies, ok := st.(store.TicketPolicies)
	if ok && slices.ContainsFunc(fs, func(f *domain.Finding) bool { return f.State.IsActive() }) {
		var err error
		if band, err = policies.TicketBand(ctx, tenantID); err != nil {
			return nil, fmt.Errorf("reading which findings get a ticket: %w", err)
		}
	}
	want := map[uuid.UUID]*domain.Finding{}
	var ids []uuid.UUID
	for _, f := range fs {
		if f.WantsTicket(band) && want[f.ID] == nil {
			want[f.ID] = f
			ids = append(ids, f.ID)
		}
	}
	var reserved []uuid.UUID
	if ok {
		var err error
		if reserved, err = policies.ReserveTickets(ctx, tenantID, ids); err != nil {
			return nil, fmt.Errorf("reserving tickets: %w", err)
		}
	} else {
		for _, id := range ids {
			got, err := st.ReserveAction(ctx, tenantID, domain.PolicyTicketOnCriticalID, id, domain.ActionCreateTicket)
			if err != nil {
				return nil, fmt.Errorf("reserving a ticket: %w", err)
			}
			if got {
				reserved = append(reserved, id)
			}
		}
	}
	events := make([]*domain.FindingEvent, 0, len(reserved))
	for _, id := range reserved {
		when := at
		if when.IsZero() {
			when = want[id].LastSeen
		}
		events = append(events, &domain.FindingEvent{
			ID: domain.NewID(), FindingID: id, At: when, Actor: "system:policy", Type: "ticket_requested",
			Note: "A ticket is requested for this finding",
			To:   json.RawMessage(`{"action":"create_ticket","rule":"ticket-on-critical","status":"reserved"}`),
		})
	}
	return events, nil
}
