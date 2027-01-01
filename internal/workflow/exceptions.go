package workflow

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/risk"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// ExceptionStore keeps the exceptions of a tenant (PostgreSQL; the in-memory store has none).
type ExceptionStore interface {
	store.Store
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	ExceptionStates(ctx context.Context, tenantID uuid.UUID) ([]exception.State, error)
	SaveExceptionState(ctx context.Context, tenantID uuid.UUID, st exception.State) error
	DeleteExceptionState(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
	CheckExceptionNow(ctx context.Context, tenantID, acceptanceID uuid.UUID) error
	HoldExceptions(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]*exception.InForce, error)
	LockRiskAcceptance(ctx context.Context, tenantID, id uuid.UUID) (*domain.RiskAcceptance, error)
	LinkFindings(ctx context.Context, tenantID, acceptanceID uuid.UUID, findings []uuid.UUID) error
	UnlinkFindings(ctx context.Context, tenantID, acceptanceID uuid.UUID, findings []uuid.UUID) error
	LockFindings(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]*domain.Finding, error)
	IsTenantMemberEmail(ctx context.Context, tenantID uuid.UUID, email string) (bool, error)
}

// exceptionRecheck is how often all the findings are compared with the condition of an exception. A scan compares its own
// findings at once: this is for what changes without one, such as the age of a finding or a newly exploited vulnerability.
const exceptionRecheck = 15 * time.Minute

// exceptionActor revokes the acceptance of an exception that was changed or deleted.
const exceptionActor = "system:exceptions"

// reread reads the findings of an acceptance again once its status is written, which holds it: a scan may have put more
// under an exception in the meantime.
func (s *Service) reread(ctx context.Context, st store.Store, ra *domain.RiskAcceptance) error {
	if ra.ExceptionRef == "" {
		return nil
	}
	now, err := st.GetRiskAcceptance(ctx, ra.TenantID, ra.ID)
	if err != nil {
		return err
	}
	ra.FindingIDs = now.FindingIDs
	return nil
}

func (s *Service) loadExceptionForApproval(ctx context.Context, st store.Store, tenantID uuid.UUID, ra *domain.RiskAcceptance) (*exception.Exception, error) {
	if ra.ExceptionRef == "" {
		return nil, nil
	}
	es, ok := st.(ExceptionStore)
	if !ok {
		return nil, nil
	}
	objs, err := es.ListPoliciesByKind(ctx, tenantID, exception.Kind)
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		if !o.InForce {
			continue
		}
		if exception.Ref(o.Namespace, o.Name) == ra.ExceptionRef {
			return exception.Parse(o.Spec)
		}
	}
	return nil, nil
}

func exceptionMatchesFinding(raw any, apps func(uuid.UUID) (risk.AppInput, error), f *domain.Finding, now time.Time) (bool, error) {
	exc, ok := raw.(*exception.Exception)
	if !ok || exc == nil {
		return true, nil
	}
	app, err := apps(f.ApplicationID)
	if err != nil {
		return false, err
	}
	return exc.Covers(f, app, now)
}

// approvedException takes out of an exception the findings that approving it could not accept, so that they are not taken for
// ones a person moved on, and asks for the findings that came since it was asked for.
func (s *Service) approvedException(ctx context.Context, st store.Store, ra *domain.RiskAcceptance, skipped []Skipped) error {
	es, ok := st.(ExceptionStore)
	if !ok || ra.ExceptionRef == "" {
		return nil
	}
	var ids []uuid.UUID
	drop := make(map[uuid.UUID]struct{}, len(skipped))
	for _, sk := range skipped {
		ids = append(ids, sk.FindingID)
		drop[sk.FindingID] = struct{}{}
	}
	if err := es.UnlinkFindings(ctx, ra.TenantID, ra.ID, ids); err != nil {
		return err
	}
	if len(drop) > 0 {
		ra.FindingIDs = slices.DeleteFunc(ra.FindingIDs, func(id uuid.UUID) bool {
			_, gone := drop[id]
			return gone
		})
	}
	return es.CheckExceptionNow(ctx, ra.TenantID, ra.ID)
}

// appsOf reads what a condition sees of each application, once.
func appsOf(ctx context.Context, st store.Store, tenantID uuid.UUID) func(uuid.UUID) (risk.AppInput, error) {
	seen := map[uuid.UUID]risk.AppInput{}
	return func(id uuid.UUID) (risk.AppInput, error) {
		if in, ok := seen[id]; ok {
			return in, nil
		}
		var app *domain.Application
		if id != uuid.Nil {
			var err error
			if app, err = st.GetApplication(ctx, tenantID, id); err != nil {
				return risk.AppInput{}, fmt.Errorf("reading the application for the exceptions: %w", err)
			}
		}
		seen[id] = risk.AppInputOf(app)
		return seen[id], nil
	}
}

// CoverFindings accepts the active findings that an exception in force covers, and releases those it holds and no longer
// covers. The findings are locked, or written in the transaction of st, and in comes from HoldExceptions or
// LockRiskAcceptance in it. It returns the accepted findings, and how many more each exception had no room for.
//
// A finding that an exception took once and a person moved on stays as the person left it.
func (s *Service) CoverFindings(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, in []*exception.InForce, findings []*domain.Finding, now time.Time) (accepted map[uuid.UUID]bool, full map[string]int, err error) {
	accepted, full = map[uuid.UUID]bool{}, map[string]int{}
	if len(in) == 0 || len(findings) == 0 {
		return accepted, full, nil
	}
	byID := map[uuid.UUID]*exception.InForce{}
	for _, x := range in {
		byID[x.Acceptance.ID] = x
	}
	ids := make([]uuid.UUID, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	covered, err := st.FindingsUnderAcceptance(ctx, tenantID, ids)
	if err != nil {
		return nil, nil, err
	}
	apps := appsOf(ctx, st, tenantID)
	for _, f := range findings {
		app, err := apps(f.ApplicationID)
		if err != nil {
			return nil, nil, err
		}
		if f.State == domain.StateRiskAccepted && f.RiskAcceptanceID != nil {
			x := byID[*f.RiskAcceptanceID]
			if x == nil {
				continue
			}
			if hit, err := x.Exception.Covers(f, app, now); err != nil || hit { // one that cannot be decided stays as it is
				continue
			}
			if err := s.releaseOne(ctx, st, x.Acceptance, f, exception.Actor(x.Ref), now, true, "released", "the finding no longer matches the exception "+x.Ref); err != nil {
				return nil, nil, err
			}
			if err := st.UnlinkFindings(ctx, tenantID, x.Acceptance.ID, []uuid.UUID{f.ID}); err != nil {
				return nil, nil, err
			}
			x.Acceptance.FindingIDs = slices.DeleteFunc(x.Acceptance.FindingIDs, func(id uuid.UUID) bool { return id == f.ID })
			delete(covered, f.ID)
		}
		if _, ok := covered[f.ID]; ok {
			continue
		}
		x, over := exception.Pick(in, f, app, now)
		if x == nil {
			for _, o := range over {
				full[o.Ref]++
			}
			continue
		}
		if err := s.accept(ctx, st, x.Acceptance, f, exception.Actor(x.Ref), now); err != nil {
			return nil, nil, err
		}
		if err := st.LinkFindings(ctx, tenantID, x.Acceptance.ID, []uuid.UUID{f.ID}); err != nil {
			return nil, nil, err
		}
		x.Acceptance.FindingIDs = append(x.Acceptance.FindingIDs, f.ID)
		accepted[f.ID] = true
	}
	return accepted, full, nil
}

// check is one exception whose findings are to be compared with its condition.
type check struct {
	exception *exception.Exception
	state     exception.State        // as it is kept now; the zero value for a new exception
	next      exception.State        // as it will be
	asked     *domain.RiskAcceptance // what now waits for a person because of it
	fresh     bool                   // there is no acceptance for what it says
	ids       []uuid.UUID            // active findings that match, at most one more than it may take
	total     int
}

// SyncExceptions brings the acceptances of a tenant in line with its exceptions: a new or changed one is asked for, the
// acceptance of a changed or deleted one is revoked, and now and then all the findings are compared with those in force.
// One exception that fails does not hold up the others.
func (s *Service) SyncExceptions(ctx context.Context, tenantID uuid.UUID) error {
	st, ok := s.store.(ExceptionStore)
	if !ok {
		return nil
	}
	now := s.now()
	objs, err := st.ListPoliciesByKind(ctx, tenantID, exception.Kind)
	if err != nil {
		return err
	}
	states, err := st.ExceptionStates(ctx, tenantID)
	if err != nil {
		return err
	}
	byRef := map[string]exception.State{}
	for _, x := range states {
		byRef[x.Ref()] = x
	}
	var checks []*check
	var errs []error
	for _, o := range objs {
		if !o.InForce {
			continue // no valid spec was ever applied
		}
		ref := exception.Ref(o.Namespace, o.Name)
		state := byRef[ref]
		delete(byRef, ref)
		e, err := exception.Parse(o.Spec)
		if err != nil { // stored by a version that accepted it: what was decided stays
			slog.WarnContext(ctx, "an exception in force cannot be read; it is left as it is", "exception", ref, "err", err)
			continue
		}
		fresh := state.SpecHash != e.Hash() || state.AcceptanceID == nil
		stale := state.CheckedAt == nil || now.Sub(*state.CheckedAt) >= exceptionRecheck
		if state.SpecHash != e.Hash() || stale && (fresh || state.Live()) {
			checks = append(checks, &check{exception: e, state: state, fresh: fresh,
				next: exception.State{Namespace: o.Namespace, Name: o.Name, SpecHash: e.Hash(), AcceptanceID: state.AcceptanceID, CheckedAt: &now}})
		}
	}
	for _, gone := range byRef { // no resource any more
		if err := s.forgetException(ctx, tenantID, gone, now); err != nil {
			errs = append(errs, fmt.Errorf("ending the deleted exception %s: %w", gone.Ref(), err))
		}
	}
	if len(checks) == 0 {
		return errors.Join(errs...)
	}
	if err := s.compare(ctx, st, tenantID, checks, now); err != nil {
		return errors.Join(append(errs, err)...)
	}
	settings, err := st.GetTenantSettings(ctx, tenantID)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, c := range checks {
		err := s.store.InTenantTx(ctx, tenantID, func(tx store.Store) error {
			if c.fresh {
				return s.ask(ctx, tx.(ExceptionStore), tenantID, c, settings, now)
			}
			return s.recheck(ctx, tx.(ExceptionStore), tenantID, c, now)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("exception %s: %w", c.next.Ref(), err))
			continue
		}
		if c.asked != nil {
			s.announceAsked(ctx, c.asked)
		}
	}
	return errors.Join(errs...)
}

// compare evaluates the conditions on every active finding of the tenant.
func (s *Service) compare(ctx context.Context, st store.Store, tenantID uuid.UUID, checks []*check, now time.Time) error {
	apps := appsOf(ctx, st, tenantID)
	var after uuid.UUID
	for {
		page, err := st.ListActiveFindings(ctx, tenantID, after, 500)
		if err != nil || len(page) == 0 {
			return err
		}
		after = page[len(page)-1].ID
		for _, f := range page {
			app, err := apps(f.ApplicationID)
			if err != nil {
				return err
			}
			for _, c := range checks {
				c.look(f, app, now)
			}
		}
	}
}

// forgetException ends the acceptance of an exception that was deleted. One made again under the same name starts afresh.
func (s *Service) forgetException(ctx context.Context, tenantID uuid.UUID, state exception.State, now time.Time) error {
	return s.store.InTenantTx(ctx, tenantID, func(tx store.Store) error {
		st := tx.(ExceptionStore)
		if _, err := s.endAcceptance(ctx, st, tenantID, state, "the exception "+state.Ref()+" was deleted", now); err != nil {
			return err
		}
		return st.DeleteExceptionState(ctx, tenantID, state.Namespace, state.Name)
	})
}

// endAcceptance revokes the acceptance of an exception if it still waits or holds, and returns the findings it named.
func (s *Service) endAcceptance(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, state exception.State, why string, now time.Time) ([]uuid.UUID, error) {
	if !state.Live() {
		return nil, nil
	}
	ra, err := st.LockRiskAcceptance(ctx, tenantID, *state.AcceptanceID)
	if err != nil {
		return nil, err
	}
	if ra.Status != domain.AcceptancePending && ra.Status != domain.AcceptanceApproved {
		return nil, nil // someone ended it in the meantime
	}
	if _, err := s.revoke(ctx, st, ra, exceptionActor, why, now); err != nil {
		return nil, err
	}
	return ra.FindingIDs, nil
}

// ask makes the risk acceptance of a new or changed exception. With the tenant's approval it waits for a person, who sees
// the findings it would take; without, it holds at once.
func (s *Service) ask(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, c *check, settings domain.TenantSettings, now time.Time) error {
	ref, sp := c.next.Ref(), c.exception.Spec
	released, err := s.endAcceptance(ctx, st, tenantID, c.state, "the exception "+ref+" was changed", now)
	if err != nil {
		return err
	}
	c.next.AcceptanceID = nil
	if err := c.addReleased(ctx, st, tenantID, released, now); err != nil {
		return err
	}
	member, err := st.IsTenantMemberEmail(ctx, tenantID, sp.Owner)
	if err != nil {
		return err
	}
	ra, err := domain.NewExceptionAcceptance(ref, domain.RiskAcceptanceRequest{Justification: sp.Justification, ImpactStatement: sp.ImpactStatement,
		Owner: sp.Owner, ExpiresAt: sp.ExpiresAt, OnExpiry: sp.OnExpiry, RestartSLAOnExpiry: sp.RestartSLAOnExpiry}, settings, now)
	var refused *domain.TriageError
	switch {
	case errors.As(err, &refused):
		c.next.Problem = refused.Msg
	case err != nil:
		return err
	case !member:
		c.next.Problem = "the owner must be a member of this tenant: " + sp.Owner + " is not"
	case c.total > sp.MaxFindings:
		c.next.Problem = fmt.Sprintf("%d findings match the condition, and maxFindings is %d: nothing was accepted. Narrow the condition, or raise maxFindings", c.total, sp.MaxFindings)
	}
	if c.next.Problem != "" {
		return st.SaveExceptionState(ctx, tenantID, c.next)
	}
	ra.TenantID = tenantID
	if settings.RiskAcceptanceApproval {
		if ra.FindingIDs, err = uncovered(ctx, st, tenantID, c.ids); err != nil {
			return err
		}
	} else {
		ra.Status, ra.Approver, ra.DecidedAt = domain.AcceptanceApproved, AutoApprover, &now
	}
	if err := st.CreateRiskAcceptance(ctx, tenantID, ra); err != nil {
		return err
	}
	c.next.AcceptanceID = &ra.ID
	if ra.Status == domain.AcceptancePending {
		if err := s.note(ctx, st, ra, "risk_acceptance_requested", exception.Actor(ref), now, ra.Justification); err != nil {
			return err
		}
		c.asked = ra
	} else if err := s.cover(ctx, st, tenantID, c, ra, now); err != nil {
		return err
	}
	return st.SaveExceptionState(ctx, tenantID, c.next)
}

// addReleased counts the findings that the changed exception held until now, which were not active when all were compared.
func (c *check) addReleased(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, released []uuid.UUID, now time.Time) error {
	findings, err := st.LockFindings(ctx, tenantID, slices.DeleteFunc(slices.Clone(released), func(id uuid.UUID) bool { return slices.Contains(c.ids, id) }))
	if err != nil {
		return err
	}
	apps := appsOf(ctx, st, tenantID)
	for _, f := range findings {
		if app, err := apps(f.ApplicationID); err != nil {
			return err
		} else if f.State.IsActive() {
			c.look(f, app, now)
		}
	}
	return nil
}

// look counts a finding that the exception covers.
func (c *check) look(f *domain.Finding, app risk.AppInput, now time.Time) {
	if hit, err := c.exception.Covers(f, app, now); err != nil || !hit {
		return
	}
	if c.total++; len(c.ids) <= c.exception.Spec.MaxFindings {
		c.ids = append(c.ids, f.ID)
	}
}

// uncovered leaves out the findings under another acceptance.
func uncovered(ctx context.Context, st store.Store, tenantID uuid.UUID, ids []uuid.UUID) ([]uuid.UUID, error) {
	covered, err := st.FindingsUnderAcceptance(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(ids), func(id uuid.UUID) bool { _, ok := covered[id]; return ok }), nil
}

// cover puts the matching findings under the approved acceptance of an exception, and releases those that no longer match.
func (s *Service) cover(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, c *check, ra *domain.RiskAcceptance, now time.Time) error {
	x := &exception.InForce{Ref: c.next.Ref(), Exception: c.exception, Acceptance: ra}
	full := 0
	// Those it holds come first: one that is released leaves room for another.
	for _, ids := range [][]uuid.UUID{slices.Clone(ra.FindingIDs), c.ids} {
		findings, err := st.LockFindings(ctx, tenantID, ids)
		if err != nil {
			return err
		}
		_, over, err := s.CoverFindings(ctx, st, tenantID, []*exception.InForce{x}, findings, now)
		if err != nil {
			return err
		}
		full = max(full, over[x.Ref])
	}
	if full > 0 {
		c.next.Problem = fmt.Sprintf("it holds as many findings as it may, %d: others match the condition and are not accepted", c.exception.Spec.MaxFindings)
	}
	return nil
}

// recheck compares the findings again with an exception whose acceptance waits or holds.
func (s *Service) recheck(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, c *check, now time.Time) error {
	ra, err := st.LockRiskAcceptance(ctx, tenantID, *c.state.AcceptanceID)
	if err != nil {
		return err
	}
	switch ra.Status {
	case domain.AcceptanceApproved:
		if !ra.ExpiresAt.After(now) {
			return nil // the expiry ends it
		}
		if err := s.cover(ctx, st, tenantID, c, ra, now); err != nil {
			return err
		}
	case domain.AcceptancePending: // what the approver is shown
		if c.total > c.exception.Spec.MaxFindings {
			c.next.Problem = fmt.Sprintf("%d findings match the condition by now, and maxFindings is %d: approving it accepts those it names, up to that many", c.total, c.exception.Spec.MaxFindings)
			break
		}
		if err := s.renew(ctx, st, tenantID, ra, c.ids, now); err != nil {
			return err
		}
	default:
		return nil // someone ended it in the meantime
	}
	return st.SaveExceptionState(ctx, tenantID, c.next)
}

// renew brings the findings of a waiting acceptance in line with those that match now.
func (s *Service) renew(ctx context.Context, st ExceptionStore, tenantID uuid.UUID, ra *domain.RiskAcceptance, ids []uuid.UUID, now time.Time) error {
	had := map[uuid.UUID]bool{}
	for _, id := range ra.FindingIDs {
		had[id] = true
	}
	var added []uuid.UUID
	for _, id := range ids {
		if !had[id] {
			added = append(added, id)
		}
		delete(had, id)
	}
	added, err := uncovered(ctx, st, tenantID, added)
	if err != nil {
		return err
	}
	var gone []uuid.UUID
	for id := range had {
		gone = append(gone, id)
	}
	if err := st.UnlinkFindings(ctx, tenantID, ra.ID, gone); err != nil {
		return err
	}
	if err := st.LinkFindings(ctx, tenantID, ra.ID, added); err != nil {
		return err
	}
	asked := *ra
	asked.FindingIDs = added
	return s.note(ctx, st, &asked, "risk_acceptance_requested", exception.Actor(ra.ExceptionRef), now, ra.Justification)
}

// RunExceptionSync brings the acceptances in line with the exceptions every interval, for every tenant that has one. Only one
// replica does it at a time. sys must see every tenant (rampart_system).
func RunExceptionSync(ctx context.Context, svc *Service, sys store.Store, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	lister, ok := sys.(interface {
		TenantsWithExceptions(ctx context.Context) ([]uuid.UUID, error)
	})
	if !ok {
		return
	}
	task := schedule.Task{ID: schedule.Exceptions, Lock: 0x52414d50_45584350, Every: interval, Pool: pool, Log: log} // "RAMPEXCP"
	task.Loop(ctx, func(ctx context.Context) {
		tenants, err := lister.TenantsWithExceptions(ctx)
		if err != nil {
			log.Warn("exceptions: listing tenants failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		for _, t := range tenants {
			if err := svc.SyncExceptions(ctx, t); err != nil {
				log.Warn("the exceptions of a tenant were not all brought up to date; the next round tries again", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
			}
		}
	})
}
