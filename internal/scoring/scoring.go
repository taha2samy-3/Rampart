// Package scoring computes and stores each finding's risk score, band and SLA, keeps them current when threat
// intelligence changes, and finds the findings whose SLA has run out (docs/06, docs/16 D28 and D40).
package scoring

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/risk"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// Intel looks up KEV and EPSS for vulnerability ids (the global vulnerability table, D19).
type Intel interface {
	Lookup(ctx context.Context, ids []string) (*enrich.FeedStore, error)
}

// PolicySource says which SLA and risk policies apply to a tenant: the tenant's object, else the cluster default,
// else the built-in one (docs/06, D41, D62).
type PolicySource interface {
	SLAPolicy(ctx context.Context, tenantID uuid.UUID) risk.SLA
	RiskPolicy(ctx context.Context, tenantID uuid.UUID) *risk.Policy
}

// BuiltinPolicy always answers with the policy of docs/06 section 4.
type BuiltinPolicy struct{}

// SLAPolicy returns the built-in policy.
func (BuiltinPolicy) SLAPolicy(context.Context, uuid.UUID) risk.SLA {
	return risk.SLA{SLAPolicy: domain.DefaultSLAPolicy()}
}

// RiskPolicy returns the built-in risk policy.
func (BuiltinPolicy) RiskPolicy(context.Context, uuid.UUID) *risk.Policy { return risk.Builtin() }

// DBPolicy answers with the tenant's SLAPolicy object when one is stored and valid, else the built-in policy
// (docs/06 section 4). It remembers each answer for a short time, because the engine asks for every batch.
type DBPolicy struct {
	store store.Store
	ttl   time.Duration
	mu    sync.Mutex
	cache map[uuid.UUID]cachedPolicy
}

type cachedPolicy struct {
	policy risk.SLA
	risk   *risk.Policy
	until  time.Time
}

// NewDBPolicy returns a policy source over the store.
func NewDBPolicy(s store.Store) *DBPolicy {
	return &DBPolicy{store: s, ttl: 30 * time.Second, cache: map[uuid.UUID]cachedPolicy{}}
}

// SLAPolicy returns the SLA policy of the tenant.
func (d *DBPolicy) SLAPolicy(ctx context.Context, tenantID uuid.UUID) risk.SLA {
	c, _ := d.load(ctx, tenantID)
	return c.policy
}

// SLAPolicyErr returns the tenant SLA policy and any store read error (without caching a fallback on failure).
func (d *DBPolicy) SLAPolicyErr(ctx context.Context, tenantID uuid.UUID) (risk.SLA, error) {
	c, err := d.load(ctx, tenantID)
	if err != nil {
		return risk.SLA{}, err
	}
	return c.policy, nil
}

// RiskPolicy returns the risk policy of the tenant (D62).
func (d *DBPolicy) RiskPolicy(ctx context.Context, tenantID uuid.UUID) *risk.Policy {
	c, _ := d.load(ctx, tenantID)
	return c.risk
}

// RiskPolicyErr returns the tenant risk policy and any store read error (without caching a fallback on failure).
func (d *DBPolicy) RiskPolicyErr(ctx context.Context, tenantID uuid.UUID) (*risk.Policy, error) {
	c, err := d.load(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return c.risk, nil
}

func (d *DBPolicy) load(ctx context.Context, tenantID uuid.UUID) (cachedPolicy, error) {
	d.mu.Lock()
	if c, ok := d.cache[tenantID]; ok && time.Now().Before(c.until) {
		d.mu.Unlock()
		return c, nil
	}
	d.mu.Unlock()
	c := cachedPolicy{policy: BuiltinPolicy{}.SLAPolicy(ctx, tenantID), risk: risk.Builtin(), until: time.Now().Add(d.ttl)}
	var storeErr error
	if spec, found, err := d.store.GetSLAPolicySpec(ctx, tenantID); err != nil {
		slog.WarnContext(ctx, "SLA policy lookup failed; not caching fallback", "tenant", tenantID, "error", err)
		storeErr = err
	} else if found {
		if p, perr := risk.ParseSLAPolicy(spec); perr == nil {
			c.policy = p
		} else {
			slog.WarnContext(ctx, "SLA policy in force is not valid any more; using the built-in policy", "tenant", tenantID, "error", perr)
		}
	}
	// A spec is stored as applied only after it compiled; compiling it again here cannot fail unless the code
	// changed, and then the built-in policy is the safe answer.
	if spec, found, err := d.store.GetRiskPolicySpec(ctx, tenantID); err != nil {
		slog.WarnContext(ctx, "risk policy lookup failed; not caching fallback", "tenant", tenantID, "error", err)
		if storeErr == nil {
			storeErr = err
		}
	} else if found {
		if p, perr := risk.ParseRiskPolicySpec(spec); perr == nil {
			c.risk = p
		} else {
			slog.WarnContext(ctx, "risk policy in force no longer compiles; using the built-in policy", "tenant", tenantID, "error", perr)
		}
	}
	if storeErr != nil {
		return c, storeErr
	}
	d.mu.Lock()
	d.cache[tenantID] = c
	d.mu.Unlock()
	return c, nil
}

// Invalidate forgets what it knows about a tenant, so the next question reads the store.
func (d *DBPolicy) Invalidate(tenantID uuid.UUID) {
	d.mu.Lock()
	delete(d.cache, tenantID)
	d.mu.Unlock()
}

// NotificationRouter routes in-app notifications to external connectors (Milestone 3.1, D45).
type NotificationRouter interface {
	RouteInAppNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) []error
}

// Scorer fills the score, band, KEV, EPSS bucket and SLA of findings.
type Scorer struct {
	store  store.Store
	intel  Intel
	policy PolicySource
	router NotificationRouter
	breach BreachHook
	now    func() time.Time
}

// BreachHook acts on the findings whose deadline passed, in the transaction that marks them (the automation policies,
// D230). What it returns is called once that transaction is over.
type BreachHook func(ctx context.Context, st store.Store, tenantID uuid.UUID, ids []uuid.UUID) (after func(), err error)

// SetBreachHook makes MarkBreaches call fn.
func (s *Scorer) SetBreachHook(fn BreachHook) { s.breach = fn }

// SetNotificationRouter configures an external notification router for in-app events.
func (s *Scorer) SetNotificationRouter(r NotificationRouter) {
	s.router = r
}

// New returns a Scorer. intel may be nil (no threat intelligence: the score has its severity and context only).
func New(s store.Store, intel Intel, policy PolicySource) *Scorer {
	if policy == nil {
		policy = BuiltinPolicy{}
	}
	return &Scorer{store: s, intel: intel, policy: policy, now: func() time.Time { return time.Now().UTC() }}
}

// RiskPolicy is the risk policy of a tenant: what a score is made of.
func (s *Scorer) RiskPolicy(ctx context.Context, tenantID uuid.UUID) *risk.Policy {
	if s == nil || s.policy == nil {
		return risk.Builtin()
	}
	return s.policy.RiskPolicy(ctx, tenantID)
}

// Policy exposes the SLA policy of a tenant, for the steps that move the clock (risk acceptance).
func (s *Scorer) Policy(ctx context.Context, tenantID uuid.UUID) domain.SLAPolicy {
	return s.policy.SLAPolicy(ctx, tenantID).SLAPolicy
}

// EPSSBucket names an exploitation probability: high from 50 %, moderate from 10 %, else low (docs/06), and "" when there is none.
func EPSSBucket(known *float64) string {
	epss := 0.0
	if known != nil {
		epss = *known
	}
	switch {
	case epss >= 0.5:
		return "high"
	case epss >= 0.1:
		return "moderate"
	case epss > 0:
		return "low"
	}
	return ""
}

// ScoreBatch scores findings of one application. It stores nothing: the caller writes the findings. The stored
// score has no time-dependent factor (D28): the age of a finding is evaluated when it is read, not stored.
func (s *Scorer) ScoreBatch(ctx context.Context, tenantID, applicationID uuid.UUID, fs []*domain.Finding) error {
	if len(fs) == 0 {
		return nil
	}
	var app *domain.Application
	if applicationID != uuid.Nil {
		a, err := s.store.GetApplication(ctx, tenantID, applicationID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil {
			app = a
		}
	}
	feeds := enrich.NewFeedStore()
	if s.intel != nil {
		var ids []string
		for _, f := range fs {
			if f.VulnerabilityID != nil && *f.VulnerabilityID != "" {
				ids = append(ids, *f.VulnerabilityID)
			}
		}
		if len(ids) > 0 {
			if got, err := s.intel.Lookup(ctx, ids); err == nil {
				feeds = got
			} else {
				slog.Warn("threat intelligence lookup failed; scoring without it", "error", err)
			}
		}
	}
	var policy risk.SLA
	var rp *risk.Policy
	if eps, ok := s.policy.(interface {
		SLAPolicyErr(ctx context.Context, tenantID uuid.UUID) (risk.SLA, error)
		RiskPolicyErr(ctx context.Context, tenantID uuid.UUID) (*risk.Policy, error)
	}); ok {
		var err error
		if policy, err = eps.SLAPolicyErr(ctx, tenantID); err != nil {
			return err
		}
		if rp, err = eps.RiskPolicyErr(ctx, tenantID); err != nil {
			return err
		}
	} else {
		policy = s.policy.SLAPolicy(ctx, tenantID)
		rp = s.policy.RiskPolicy(ctx, tenantID)
	}
	for _, f := range fs {
		Apply(f, app, feeds, rp, policy)
	}
	return nil
}

// InputOf is what the policies read about a finding: its own facts, the intelligence in feeds, and the context of its application
// (docs/06 section 2, D62).
func InputOf(f *domain.Finding, app *domain.Application, feeds *enrich.FeedStore) risk.Input {
	in := risk.Input{Finding: risk.FindingInput{
		Severity: string(f.Severity), Category: string(f.Category), RuleID: f.RuleID, Scanner: f.RuleScannerFamily,
		CWEs: f.CWEs, SecretVerified: f.SecretVerified, Track: f.Track,
	}}
	if f.VulnerabilityID != nil && *f.VulnerabilityID != "" && feeds != nil {
		id := *f.VulnerabilityID
		in.Vuln.ID = id
		_, in.Vuln.KEV = feeds.GetKEV(id)
		if e, ok := feeds.GetEPSS(id); ok {
			in.Vuln.EPSS, in.Vuln.EPSSKnown = e.EPSS, true
		}
		if e, ok := feeds.GetExploitation(id); ok {
			in.Vuln.Exploited, in.Vuln.ExploitedSources, in.Vuln.ExploitMaturity = e.Exploited, e.Sources, e.Maturity
		}
		if v, ok := feeds.GetSSVC(id); ok {
			in.Vuln.Automatable, in.Vuln.TechnicalImpact = v.Automatable, v.TechnicalImpact
		}
	}
	if app != nil {
		in.App = risk.AppInputOf(app)
	}
	return in
}

// Breakdown is the explainable score of a finding under a risk policy, with the decision of the SLA policy (D239). It has no age
// factor (D28).
func Breakdown(f *domain.Finding, app *domain.Application, feeds *enrich.FeedStore, p *risk.Policy, sla risk.SLA) risk.ScoreBreakdown {
	if p == nil {
		p = risk.Builtin()
	}
	in := InputOf(f, app, feeds)
	b := p.Evaluate(in)
	var err error
	if b.Decision, err = sla.Decide(in); err != nil {
		b.Errors = append(b.Errors, "decision: "+err.Error())
	}
	return b
}

// Explain is Breakdown for the API: the same numbers that are stored, read with the current intelligence.
// apps caches applications for the length of one request.
func (s *Scorer) Explain(ctx context.Context, tenantID uuid.UUID, f *domain.Finding, feeds *enrich.FeedStore, apps map[uuid.UUID]*domain.Application) risk.ScoreBreakdown {
	app, ok := apps[f.ApplicationID]
	if !ok {
		a, err := s.store.GetApplication(ctx, tenantID, f.ApplicationID)
		if err == nil {
			app = a
			apps[f.ApplicationID] = app
		} else if errors.Is(err, store.ErrNotFound) {
			apps[f.ApplicationID] = nil
		} else {
			slog.WarnContext(ctx, "application lookup failed during score explain; not caching nil", "tenant", tenantID, "application", f.ApplicationID, "error", err)
		}
	}
	return Breakdown(f, app, feeds, s.policy.RiskPolicy(ctx, tenantID), s.policy.SLAPolicy(ctx, tenantID))
}

// Breakdowns explains the scores of many findings at once, by finding: Explain with one look at the intelligence for all of them.
func (s *Scorer) Breakdowns(ctx context.Context, tenantID uuid.UUID, fs []*domain.Finding) (map[uuid.UUID]risk.ScoreBreakdown, error) {
	feeds := enrich.NewFeedStore()
	var ids []string
	for _, f := range fs {
		if f.VulnerabilityID != nil && *f.VulnerabilityID != "" {
			ids = append(ids, *f.VulnerabilityID)
		}
	}
	if s.intel != nil && len(ids) > 0 {
		got, err := s.intel.Lookup(ctx, ids)
		if err != nil {
			return nil, err
		}
		feeds = got
	}
	apps, out := map[uuid.UUID]*domain.Application{}, make(map[uuid.UUID]risk.ScoreBreakdown, len(fs))
	for _, f := range fs {
		if _, ok := out[f.ID]; !ok {
			out[f.ID] = s.Explain(ctx, tenantID, f, feeds, apps)
		}
	}
	return out, nil
}

// Apply scores one finding in place from its application, the intelligence in feeds, the risk policy and the
// SLA policy.
func Apply(f *domain.Finding, app *domain.Application, feeds *enrich.FeedStore, rp *risk.Policy, policy risk.SLA) {
	b := Breakdown(f, app, feeds, rp, policy)
	f.RiskScore, f.RiskBand, f.KEV = b.TotalScore, b.Band, b.HasKEV
	f.EPSSBucket, f.Decision = EPSSBucket(b.EPSSScore), ""
	if b.Decision != nil {
		f.Decision = b.Decision.Name
	}
	criticality := "low"
	if app != nil {
		criticality = strings.ToLower(app.BusinessCriticality)
	}

	var kevDue *time.Time
	if f.VulnerabilityID != nil {
		if e, ok := feeds.GetKEV(*f.VulnerabilityID); ok && e.DueDate != nil {
			kevDue = e.DueDate
		}
	}
	setSLA(f, b.Decision, criticality, kevDue, policy)
}

// setSLA moves the due date of an active finding to what the policy says for its decision or its band (docs/06 section 4):
// from the original start, never later than a due date that has already been breached, and not at all while the
// clock is paused.
func setSLA(f *domain.Finding, decision *risk.Decision, criticality string, kevDue *time.Time, policy risk.SLA) {
	if f.SLAStart == nil {
		start := f.FirstSeen
		if start.IsZero() {
			return
		}
		f.SLAStart = &start
	}
	if !f.State.IsActive() || f.SLAPausedAt != nil {
		return
	}
	due := policy.DueOf(decision, f.RiskBand, criticality, *f.SLAStart, kevDue)
	if f.SLABreachedAt != nil && f.SLADue != nil && (due == nil || due.After(*f.SLADue)) {
		return // a re-score never gives back time that has already run out
	}
	f.SLADue = due
}

// Rescore re-scores the active findings of a tenant that have a vulnerability id, and stores those whose score,
// band, KEV, EPSS bucket or due date changed. It runs after the feeds change (docs/16 D28: an EPSS or KEV change
// re-scores). It returns how many findings changed.
func (s *Scorer) Rescore(ctx context.Context, tenantID uuid.UUID) (int, error) {
	return s.rescoreAll(ctx, tenantID, s.store.ListFindingsForRescore)
}

// RecomputeSLA recomputes the due date (and the score) of every active finding of a tenant. It runs when the
// tenant's SLAPolicy changed (docs/04: "enqueue recompute job when changed").
func (s *Scorer) RecomputeSLA(ctx context.Context, tenantID uuid.UUID) (int, error) {
	if inv, ok := s.policy.(interface{ Invalidate(uuid.UUID) }); ok {
		inv.Invalidate(tenantID)
	}
	return s.rescoreAll(ctx, tenantID, s.store.ListActiveFindings)
}

func (s *Scorer) rescoreAll(ctx context.Context, tenantID uuid.UUID, list func(ctx context.Context, tenantID, after uuid.UUID, limit int) ([]*domain.Finding, error)) (int, error) {
	changed := 0
	after := uuid.Nil
	for {
		page, err := list(ctx, tenantID, after, 500)
		if err != nil {
			return changed, err
		}
		if len(page) == 0 {
			return changed, nil
		}
		after = page[len(page)-1].ID
		before := make(map[uuid.UUID]domain.Finding, len(page))
		for _, f := range page {
			before[f.ID] = *f
		}
		// One application per finding: group, so each is read once.
		byApp := map[uuid.UUID][]*domain.Finding{}
		for _, f := range page {
			byApp[f.ApplicationID] = append(byApp[f.ApplicationID], f)
		}
		var dirty []*domain.Finding
		for app, fs := range byApp {
			if err := s.ScoreBatch(ctx, tenantID, app, fs); err != nil {
				return changed, err
			}
			for _, f := range fs {
				if riskChanged(before[f.ID], *f) {
					dirty = append(dirty, f)
				}
			}
		}
		if len(dirty) > 0 {
			if vs, ok := s.store.(interface {
				UpdateFindingRiskVersioned(ctx context.Context, tenantID uuid.UUID, fs []*domain.Finding, expected map[uuid.UUID]int) error
			}); ok {
				expected := make(map[uuid.UUID]int, len(dirty))
				for _, f := range dirty {
					expected[f.ID] = before[f.ID].Version
				}
				if err := vs.UpdateFindingRiskVersioned(ctx, tenantID, dirty, expected); err != nil {
					return changed, err
				}
			} else if err := s.store.UpdateFindingRisk(ctx, tenantID, dirty); err != nil {
				return changed, err
			}
			changed += len(dirty)
		}
	}
}

func riskChanged(a, b domain.Finding) bool {
	same := func(x, y *time.Time) bool {
		if x == nil || y == nil {
			return x == y
		}
		return x.Equal(*y)
	}
	return a.RiskScore != b.RiskScore || a.RiskBand != b.RiskBand || a.KEV != b.KEV || a.EPSSBucket != b.EPSSBucket || a.Decision != b.Decision || !same(a.SLADue, b.SLADue) || !same(a.SLAStart, b.SLAStart)
}

// MarkBreaches records, for a tenant, every active, unpaused finding whose due date has passed and that was not
// yet marked, and puts `sla_breached` on its timeline. It returns how many it marked. The mark, the timeline and what the
// policies do about it are one transaction, so a sweep that fails is done again by the next one.
func (s *Scorer) MarkBreaches(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	var ids []uuid.UUID
	var notif *domain.Notification
	after := func() {}
	err := s.store.InTenantTx(ctx, tenantID, func(st store.Store) error {
		var err error
		if ids, err = st.MarkSLABreaches(ctx, tenantID, now); err != nil || len(ids) == 0 {
			return err
		}
		events := make([]*domain.FindingEvent, 0, len(ids))
		for _, id := range ids {
			events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: id, At: now, Actor: "system:sla", Type: "sla_breached"})
		}
		if err := st.RecordFindingEvents(ctx, tenantID, events); err != nil {
			return err
		}
		if nt, ok := st.(store.Notifications); ok {
			notif = s.breachNotification(len(ids), now)
			if err := nt.CreateNotification(ctx, tenantID, notif); err != nil {
				slog.WarnContext(ctx, "creating breach notification failed; rolling back breach marks", "tenant", tenantID, "kind", notif.Kind, "err", err)
				return err
			}
		}
		if s.breach == nil {
			return nil
		}
		after, err = s.breach(ctx, st, tenantID, ids)
		return err
	})
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	s.notifyBreaches(ctx, tenantID, notif)
	after()
	return len(ids), nil
}

// recomputeCheckEvery is how often the flag of a changed policy is looked for. The breach sweep stays on its own,
// slower interval: it walks every finding of every tenant, while the flag is one indexed query. A policy change used
// to wait for the next sweep (15 minutes), and for that time the list was sorted by the old scores while the
// inspector explained the new ones.
var recomputeCheckEvery = 30 * time.Second

// RecomputeChanged recomputes the due dates and scores of every tenant whose SLA or risk policy changed, and clears
// the flag. It returns how many tenants it recomputed.
func RecomputeChanged(ctx context.Context, sc *Scorer, sys store.Store, log *slog.Logger) int {
	changed, err := sys.TenantsNeedingSLARecompute(ctx)
	if err != nil {
		log.Warn("sla recompute: checking pending tenants failed", "error", err)
		schedule.Fail(ctx, err)
		return 0
	}
	done := 0
	for _, t := range changed {
		var snap int64
		hasSnap := false
		if gs, ok := sc.store.(interface {
			SnapshotSLARecompute(ctx context.Context, tenantID uuid.UUID) (int64, error)
		}); ok {
			var serr error
			snap, serr = gs.SnapshotSLARecompute(ctx, t)
			if serr != nil {
				log.Warn("sla recompute: snapshotting generation failed", "tenant", t, "error", serr)
				schedule.FailFor(ctx, t, serr)
				continue
			}
			hasSnap = true
		}
		n, err := sc.RecomputeSLA(ctx, t)
		if err != nil {
			log.Warn("sla recompute failed", "tenant", t, "error", err)
			schedule.FailFor(ctx, t, err)
			continue
		}
		if hasSnap {
			if gc, ok := sc.store.(interface {
				ClearSLARecomputeIfMatch(ctx context.Context, tenantID uuid.UUID, gen int64) error
			}); ok {
				if err := gc.ClearSLARecomputeIfMatch(ctx, t, snap); err != nil {
					log.Warn("sla recompute: clearing the flag failed", "tenant", t, "error", err)
					schedule.FailFor(ctx, t, err)
					continue
				}
			} else if err := sc.store.ClearSLARecompute(ctx, t); err != nil {
				log.Warn("sla recompute: clearing the flag failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
				continue
			}
		} else if err := sc.store.ClearSLARecompute(ctx, t); err != nil {
			log.Warn("sla recompute: clearing the flag failed", "tenant", t, "error", err)
			schedule.FailFor(ctx, t, err)
			continue
		}
		log.Info("sla due dates recomputed after a policy change", "tenant", t, "findings", n)
		done++
	}
	return done
}

// RunSweeper recomputes after a policy change every 30 seconds and marks breaches for every tenant every interval.
// One replica works at a time (an advisory lock).
func RunSweeper(ctx context.Context, sc *Scorer, sys store.Store, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	task := schedule.Task{ID: schedule.Deadlines, Lock: 0x52414d50_534c4121, Every: interval, Pool: pool, Log: log} // "RAMPSLA!"
	sweep := func(ctx context.Context) {
		tenants, err := sys.ListTenantIDs(ctx)
		if err != nil {
			log.Warn("sla sweep: listing tenants failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		// A tenant whose policy changed has every due date recomputed first, so the breaches below follow it.
		RecomputeChanged(ctx, sc, sys, log)
		now := time.Now().UTC()
		for _, t := range tenants {
			if n, err := sc.MarkBreaches(ctx, t, now); err != nil {
				log.Warn("sla sweep failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			} else if n > 0 {
				log.Info("sla breaches marked", "tenant", t, "count", n)
			}
			if _, err := sc.WarnDueSoon(ctx, t, now); err != nil {
				log.Warn("sla warning failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			}
			if _, err := sc.WarnExpiringAcceptances(ctx, t, now); err != nil {
				log.Warn("acceptance expiry warning failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			}
			if _, err := sc.WarnSilentSources(ctx, t, now); err != nil {
				log.Warn("looking for scanners that stopped failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			}
			if _, err := sc.WarnExpiringAttestations(ctx, t, now); err != nil {
				log.Warn("attestation expiry warning failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			}
		}
	}
	task.Once(ctx, sweep)
	fast := time.NewTicker(min(recomputeCheckEvery, interval))
	defer fast.Stop()
	slow := time.NewTicker(interval)
	defer slow.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			task.Locked(ctx, func(ctx context.Context) {
				RecomputeChanged(ctx, sc, sys, log)
				announceCampaigns(ctx, sc, sys, log)
				announceTasks(ctx, sc, sys, log)
			})
			task.IfAsked(ctx, sweep)
		case <-slow.C:
			task.Once(ctx, sweep)
		}
	}
}

// RescoreAll re-scores every tenant. It is what runs after a feed sync.
func RescoreAll(ctx context.Context, sc *Scorer, sys store.Store, log *slog.Logger) {
	tenants, err := sys.ListTenantIDs(ctx)
	if err != nil {
		log.Warn("rescore: listing tenants failed", "error", err)
		return
	}
	for _, t := range tenants {
		n, err := sc.Rescore(ctx, t)
		if err != nil {
			log.Warn("rescore failed", "tenant", t, "error", err)
			continue
		}
		if n > 0 {
			log.Info("findings re-scored", "tenant", t, "count", n)
		}
	}
}
