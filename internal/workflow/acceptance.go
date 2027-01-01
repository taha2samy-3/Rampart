// Package workflow holds the multi-step decisions of triage: risk acceptance, with its approval and expiry
// (docs/06 section 6, docs/16 D39). Every step runs in one tenant transaction.
package workflow

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// Service runs risk-acceptance steps against a store.
type Service struct {
	store  store.Store
	scorer Scorer // optional
	router Router // optional
	now    func() time.Time
}

// Scorer carries the SLA policy and re-scores a finding whose clock moved.
type Scorer interface {
	Policy(ctx context.Context, tenantID uuid.UUID) domain.SLAPolicy
	ScoreBatch(ctx context.Context, tenantID, applicationID uuid.UUID, fs []*domain.Finding) error
}

// SetScorer lets the service pause and resume the SLA clock of the findings it accepts and releases.
func (s *Service) SetScorer(sc Scorer) { s.scorer = sc }

func (s *Service) policy(ctx context.Context, tenantID uuid.UUID) domain.SLAPolicy {
	if s.scorer != nil {
		return s.scorer.Policy(ctx, tenantID)
	}
	return domain.DefaultSLAPolicy()
}

// New returns a Service.
func New(s store.Store) *Service {
	return &Service{store: s, now: func() time.Time { return time.Now().UTC() }}
}

// Outcome says what a step did to the findings of an acceptance.
type Outcome struct {
	Acceptance domain.RiskAcceptance `json:"acceptance"`
	Applied    int                   `json:"applied"`
	// Skipped lists findings the acceptance could not be applied to, with why (they changed since the request).
	Skipped []Skipped `json:"skipped"`
}

// Skipped is a finding a step left alone.
type Skipped struct {
	FindingID uuid.UUID `json:"finding_id"`
	Reason    string    `json:"reason"`
}

// AutoApprover is the approver recorded when the tenant does not require approval.
const AutoApprover = "system:auto"

func refuse(format string, a ...any) error {
	return &domain.TriageError{Msg: fmt.Sprintf(format, a...)}
}

// Request files an acceptance. Without tenant approval it is approved at once and applied; with it, it waits.
func (s *Service) Request(ctx context.Context, tenantID uuid.UUID, requester string, req domain.RiskAcceptanceRequest) (*Outcome, error) {
	settings, err := s.store.GetTenantSettings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	ra, err := domain.NewRiskAcceptance(req, requester, settings, now)
	if err != nil {
		return nil, err
	}
	ra.TenantID = tenantID
	var out *Outcome
	err = s.store.InTenantTx(ctx, tenantID, func(st store.Store) error {
		// Lock candidate findings before checking active coverage so concurrent requests cannot double-cover.
		if locker, ok := st.(interface {
			LockFindings(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]*domain.Finding, error)
		}); ok {
			if _, err := locker.LockFindings(ctx, tenantID, ra.FindingIDs); err != nil {
				return err
			}
		}
		// Every finding must exist, still be active, and not be under another acceptance already.
		covered, err := st.FindingsUnderAcceptance(ctx, tenantID, ra.FindingIDs)
		if err != nil {
			return err
		}
		for _, id := range ra.FindingIDs {
			f, _, err := st.GetFinding(ctx, tenantID, id)
			if err != nil || f == nil {
				return refuse("finding %s was not found", id)
			}
			if other, ok := covered[id]; ok {
				return refuse("finding %s is already covered by risk acceptance %s", id, other)
			}
			if !f.State.IsActive() {
				return refuse("finding %s is %s: only an open, under-investigation or affected finding can have its risk accepted", id, f.State)
			}
		}
		if !settings.RiskAcceptanceApproval {
			ra.Status, ra.Approver, ra.DecidedAt = domain.AcceptanceApproved, AutoApprover, &now
		}
		if err := st.CreateRiskAcceptance(ctx, tenantID, ra); err != nil {
			return err
		}
		out = &Outcome{Acceptance: *ra, Skipped: []Skipped{}}
		if ra.Status == domain.AcceptanceApproved {
			applied, skipped, err := s.apply(ctx, st, ra, requester, now)
			out.Applied, out.Skipped = applied, skipped
			return err
		}
		return s.note(ctx, st, ra, "risk_acceptance_requested", requester, now, ra.Justification)
	})
	if err != nil {
		return nil, err
	}
	if ra.Status == domain.AcceptancePending {
		s.announceAsked(ctx, ra)
	}
	return out, nil
}

// Approve lets someone other than the requester approve a pending acceptance, which puts its findings in risk_accepted.
func (s *Service) Approve(ctx context.Context, tenantID, id uuid.UUID, approver string) (*Outcome, error) {
	var out *Outcome
	now := s.now()
	err := s.store.InTenantTx(ctx, tenantID, func(st store.Store) error {
		ra, err := st.GetRiskAcceptance(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if ra.Status != domain.AcceptancePending {
			return refuse("this risk acceptance is %s, not pending", ra.Status)
		}
		if !ra.ExpiresAt.After(now) {
			return refuse("this risk acceptance expired on %s", ra.ExpiresAt.UTC().Format(time.RFC3339))
		}
		if strings.EqualFold(ra.Requester, approver) { // an e-mail is the same in any case
			return refuse("the person who asked cannot approve their own risk acceptance")
		}
		if err := st.SetRiskAcceptanceStatus(ctx, tenantID, id, domain.AcceptancePending, domain.AcceptanceApproved, approver, "", now); err != nil {
			return err
		}
		ra.Status, ra.Approver, ra.DecidedAt = domain.AcceptanceApproved, approver, &now
		if err := s.reread(ctx, st, ra); err != nil {
			return err
		}
		exc, err := s.loadExceptionForApproval(ctx, st, tenantID, ra)
		if err != nil {
			return err
		}
		applied, skipped, err := s.applyWithException(ctx, st, ra, exc, approver, now)
		if err != nil {
			return err
		}
		if err := s.approvedException(ctx, st, ra, skipped); err != nil {
			return err
		}
		out = &Outcome{Acceptance: *ra, Applied: applied, Skipped: skipped}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.tellRequester(ctx, &out.Acceptance, approver, "")
	return out, nil
}

// Reject turns a pending acceptance down, with a reason the requester can read.
func (s *Service) Reject(ctx context.Context, tenantID, id uuid.UUID, by, reason string) (*domain.RiskAcceptance, error) {
	if reason == "" {
		return nil, refuse("say why it is rejected: the requester will read it")
	}
	var ra *domain.RiskAcceptance
	now := s.now()
	err := s.store.InTenantTx(ctx, tenantID, func(st store.Store) error {
		var err error
		if ra, err = st.GetRiskAcceptance(ctx, tenantID, id); err != nil {
			return err
		}
		if ra.Status != domain.AcceptancePending {
			return refuse("this risk acceptance is %s, not pending", ra.Status)
		}
		if err := st.SetRiskAcceptanceStatus(ctx, tenantID, id, domain.AcceptancePending, domain.AcceptanceRejected, by, reason, now); err != nil {
			return err
		}
		ra.Status, ra.Approver, ra.DecisionNote, ra.DecidedAt = domain.AcceptanceRejected, by, reason, &now
		return s.note(ctx, st, ra, "risk_acceptance_rejected", by, now, reason)
	})
	if err != nil {
		return nil, err
	}
	s.tellRequester(ctx, ra, by, reason)
	return ra, nil
}

// Revoke ends an acceptance early (or withdraws a pending one). Findings it still holds go back to where they came from.
func (s *Service) Revoke(ctx context.Context, tenantID, id uuid.UUID, by, reason string) (*Outcome, error) {
	var out *Outcome
	now := s.now()
	err := s.store.InTenantTx(ctx, tenantID, func(st store.Store) error {
		ra, err := st.GetRiskAcceptance(ctx, tenantID, id)
		if err != nil {
			return err
		}
		out, err = s.revoke(ctx, st, ra, by, reason, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.tellRequester(ctx, &out.Acceptance, by, reason)
	return out, nil
}

func (s *Service) revoke(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, by, reason string, now time.Time) (*Outcome, error) {
	from := ra.Status
	if from != domain.AcceptancePending && from != domain.AcceptanceApproved {
		return nil, refuse("this risk acceptance is %s and cannot be revoked", from)
	}
	if err := st.SetRiskAcceptanceStatus(ctx, ra.TenantID, ra.ID, from, domain.AcceptanceRevoked, by, reason, now); err != nil {
		return nil, err
	}
	ra.Status, ra.DecisionNote, ra.DecidedAt = domain.AcceptanceRevoked, reason, &now
	if err := s.reread(ctx, st, ra); err != nil {
		return nil, err
	}
	out := &Outcome{Acceptance: *ra, Skipped: []Skipped{}}
	var err error
	if from == domain.AcceptancePending {
		return out, s.note(ctx, st, ra, "risk_acceptance_revoked", by, now, reason)
	}
	out.Applied, err = s.release(ctx, st, ra, by, now, true, "revoked", reason)
	return out, err
}

// ExpireDue ends every approved acceptance of the tenant whose expiry has passed, as its onExpiry says
// (docs/16 D18): reactivate returns each finding to where it came from, or resolves it when no scanner reports
// it any more; notify_only leaves the findings accepted and says so on their timeline.
func (s *Service) ExpireDue(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	due, err := s.store.ListDueAcceptances(ctx, tenantID, now)
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, ra := range due {
		err := s.store.InTenantTx(ctx, tenantID, func(st store.Store) error {
			if err := st.SetRiskAcceptanceStatus(ctx, tenantID, ra.ID, domain.AcceptanceApproved, domain.AcceptanceExpired, "system:expiry", "", now); err != nil {
				return err
			}
			ra.Status = domain.AcceptanceExpired
			if err := s.reread(ctx, st, ra); err != nil {
				return err
			}
			_, err := s.release(ctx, st, ra, "system:expiry", now, ra.OnExpiry == domain.OnExpiryReactivate, "expired", "")
			return err
		})
		if errors.Is(err, store.ErrVersionConflict) { // someone revoked it between the list and now
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("expiring risk acceptance %s: %w", ra.ID, err))
			continue
		}
		n++
		s.announceEnded(ctx, ra)
	}
	return n, errors.Join(errs...)
}

// apply puts the findings of an approved acceptance into risk_accepted. A finding that stopped being active since
// the request is skipped, with a reason, and the rest still go through.
func (s *Service) apply(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, actor string, now time.Time) (int, []Skipped, error) {
	return s.applyWithException(ctx, st, ra, nil, actor, now)
}

func (s *Service) applyWithException(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, exc any, actor string, now time.Time) (int, []Skipped, error) {
	skipped := []Skipped{}
	applied := 0
	apps := appsOf(ctx, st, ra.TenantID)
	for _, id := range ra.FindingIDs {
		f, _, err := st.GetFinding(ctx, ra.TenantID, id)
		if err != nil || f == nil {
			skipped = append(skipped, Skipped{id, "the finding no longer exists"})
			continue
		}
		if !f.State.IsActive() {
			skipped = append(skipped, Skipped{id, "the finding is " + string(f.State) + ", not open, under investigation or affected"})
			continue
		}
		if exc != nil {
			match, err := exceptionMatchesFinding(exc, apps, f, now)
			if err != nil {
				return applied, skipped, err
			}
			if !match {
				skipped = append(skipped, Skipped{id, "the finding no longer matches the exception condition"})
				continue
			}
		}
		if err := s.accept(ctx, st, ra, f, actor, now); err != nil {
			return applied, skipped, err
		}
		applied++
	}
	return applied, skipped, nil
}

// accept puts one active finding into risk_accepted under an acceptance, and stops its deadline.
func (s *Service) accept(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, f *domain.Finding, actor string, now time.Time) error {
	version := f.Version
	rid := ra.ID
	note := "risk acceptance " + ra.ID.String() + ": " + ra.Justification
	if len(note) > domain.MaxNote {
		note = "risk acceptance " + ra.ID.String()
	}
	events, err := domain.ApplyTriage(f, domain.TriageRequest{State: domain.StateRiskAccepted, Note: note, ViaRiskAcceptance: true, RiskAcceptanceID: &rid}, actor, now)
	if err != nil {
		return err
	}
	events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: f.ID, At: now, Actor: actor, Type: "risk_acceptance_approved", Note: ra.ID.String()})
	if s.policy(ctx, ra.TenantID).PauseDuringRiskAcceptance && f.SLAPausedAt == nil { // docs/06 section 4
		paused := now
		f.SLAPausedAt = &paused
	}
	return st.UpdateFindingTriage(ctx, ra.TenantID, f, version, events)
}

// release takes the findings still held by an acceptance out of risk_accepted (when restore is set) and records
// why on each timeline. A finding someone already moved on is left alone.
func (s *Service) release(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, actor string, now time.Time, restore bool, why, note string) (int, error) {
	n := 0
	for _, id := range ra.FindingIDs {
		f, _, err := st.GetFinding(ctx, ra.TenantID, id)
		if err != nil || f == nil || f.State != domain.StateRiskAccepted || f.RiskAcceptanceID == nil || *f.RiskAcceptanceID != ra.ID {
			continue
		}
		if err := s.releaseOne(ctx, st, ra, f, actor, now, restore, why, note); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (s *Service) releaseOne(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, f *domain.Finding, actor string, now time.Time, restore bool, why, note string) error {
	version := f.Version
	var events []*domain.FindingEvent
	if restore {
		var err error
		if events, err = domain.ApplyTriage(f, domain.TriageRequest{State: restoreTarget(f), Note: "risk acceptance " + why}, actor, now); err != nil {
			return err
		}
		s.resumeSLA(ctx, f, ra, now)
	}
	events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: f.ID, At: now, Actor: actor, Type: "risk_acceptance_" + why, Note: firstNonEmpty(note, ra.ID.String())})
	return st.UpdateFindingTriage(ctx, ra.TenantID, f, version, events)
}

// resumeSLA restarts the clock of a finding whose acceptance ended: the time it spent accepted is not counted
// (the due date moves by it), or the clock starts again from now when the acceptance says so (docs/06 section 4).
func (s *Service) resumeSLA(ctx context.Context, f *domain.Finding, ra *domain.RiskAcceptance, now time.Time) {
	if f.SLAPausedAt == nil {
		return
	}
	paused := now.Sub(*f.SLAPausedAt)
	f.SLAPausedAt = nil
	if ra.RestartSLAOnExpiry {
		f.SLAStart, f.SLABreachedAt = &now, nil
		s.rescore(ctx, f)
		return
	}
	// Shift the start with the due date, so a later re-score (which counts from the start) keeps the time that
	// was spent accepted out of the clock.
	if f.SLAStart != nil {
		start := f.SLAStart.Add(paused)
		f.SLAStart = &start
	}
	if f.SLADue != nil {
		due := f.SLADue.Add(paused)
		f.SLADue = &due
	}
	s.rescore(ctx, f)
}

// rescore recomputes the due date of an active finding whose clock moved.
func (s *Service) rescore(ctx context.Context, f *domain.Finding) {
	if s.scorer != nil && f.State.IsActive() {
		_ = s.scorer.ScoreBatch(ctx, f.TenantID, f.ApplicationID, []*domain.Finding{f})
	}
}

// restoreTarget is where a finding goes when its acceptance ends (docs/16 D18): resolved when no scanner reports
// it any more, else the disposition it had before, else open.
func restoreTarget(f *domain.Finding) domain.FindingState {
	if f.Detection == domain.DetectionAbsent {
		return domain.StateFixed
	}
	if f.PreviousState.IsActive() {
		return f.PreviousState
	}
	return domain.StateOpen
}

// note records an event on every finding of the acceptance, without changing them.
func (s *Service) note(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, typ, actor string, at time.Time, text string) error {
	events := make([]*domain.FindingEvent, 0, len(ra.FindingIDs))
	for _, id := range ra.FindingIDs {
		events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: id, At: at, Actor: actor, Type: typ, Note: text})
	}
	return st.RecordFindingEvents(ctx, ra.TenantID, events)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// RunExpirySweeper ends due acceptances every interval, for every tenant that has one. Only one replica sweeps at
// a time (an advisory lock). sys must see every tenant (rampart_system); the steps themselves run as the
// application role through svc, one tenant per transaction.
func RunExpirySweeper(ctx context.Context, svc *Service, sys store.Store, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	task := schedule.Task{ID: schedule.Acceptances, Lock: 0x52414d50_45585052, Every: interval, Pool: pool, Log: log} // "RAMPEXPR"
	task.Loop(ctx, func(ctx context.Context) {
		now := time.Now().UTC()
		tenants, err := sys.TenantsWithDueAcceptances(ctx, now)
		if err != nil {
			log.Warn("risk acceptance expiry: listing tenants failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		for _, t := range tenants {
			n, err := svc.ExpireDue(ctx, t, now)
			if err != nil {
				log.Warn("risk acceptance expiry failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
				continue
			}
			if n > 0 {
				log.Info("risk acceptances expired", "tenant", t, "count", n)
			}
		}
	})
}
