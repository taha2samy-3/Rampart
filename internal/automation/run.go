package automation

import (
	"cmp"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

// Named is a policy in force with the name the timeline and the results show it under.
type Named struct {
	// Ref is cluster:<name> for a ClusterAutomationPolicy and <namespace>/<name> for a tenant's own.
	Ref    string
	Policy *Policy
	// Refuse says why the actions cannot be carried out now, for example an owner who is not a member of the tenant.
	Refuse string
}

// Ref names a policy by where it is from: the origin is cluster or tenant.
func Ref(origin, namespace, name string) string {
	if origin == "cluster" {
		return "cluster:" + name
	}
	return namespace + "/" + name
}

// Actor is who the timeline says made a change of the policy.
func (n Named) Actor() string { return "policy:" + n.Ref }

// Outcomes of a match.
const (
	OutcomeSimulated = "simulated" // it would have been done
	OutcomeApplied   = "applied"
	OutcomeNothing   = "nothing_to_change" // the finding is already as the policy wants it
	OutcomeRefused   = "refused"           // the finding does not allow it, for example its state cannot move there
	OutcomeError     = "error"             // the condition could not be decided
)

// Match is one policy that matched one finding, or could not be decided on it.
type Match struct {
	PolicyRef string
	FindingID uuid.UUID
	At        time.Time
	Mode      string
	Outcome   string
	Detail    string
}

// Key names one policy on one finding.
type Key struct {
	PolicyRef string
	FindingID uuid.UUID
}

// Item is a finding and what happened to it in the scan.
type Item struct {
	Finding *domain.Finding
	Trigger string
}

// Result is what a run of the policies gave.
type Result struct {
	Matches []Match
	// Events of each changed finding, by its id. The caller stores them with the finding, and gives it its new version.
	Events map[uuid.UUID][]*domain.FindingEvent
	// Decided are the findings a policy took out of the active states: they are not new for the CI gate.
	Decided map[uuid.UUID]bool
}

// Sort puts the policies in the order they run: by priority, then by name.
func Sort(ps []Named) {
	slices.SortStableFunc(ps, func(a, b Named) int {
		return cmp.Or(cmp.Compare(a.Policy.Spec.Priority, b.Policy.Spec.Priority), cmp.Compare(a.Ref, b.Ref))
	})
}

// overrules says why the policy may not act on f: a decision that stands, made by a person or by a policy that ran
// before, is not replaced by another one. The same decision again is not a conflict.
func (p *Policy) overrules(f *domain.Finding) string {
	a := p.Spec.Actions
	if a.SetState != nil && !f.State.IsActive() && string(f.State) != a.SetState.State {
		return "the finding is already decided: " + string(f.State)
	}
	if a.SetSeverity != nil && f.SeverityOverrideReason != nil && f.Severity != domain.ParseSeverity(a.SetSeverity.Severity) {
		return "the severity is already overridden: " + string(f.Severity)
	}
	return ""
}

// Run evaluates the policies, in order, on each finding of an application, and changes the findings that enforced ones
// match. Each policy sees what those before it did.
//
// done reports whether a policy was already enforced on a finding. It acts once per finding, so that a person who undoes
// what a policy did is not overruled by the next scan.
func Run(policies []Named, items []Item, app risk.AppInput, now time.Time, done func(ref string, finding uuid.UUID) bool) Result {
	res := Result{Decided: map[uuid.UUID]bool{}, Events: map[uuid.UUID][]*domain.FindingEvent{}}
	for _, it := range items {
		f := it.Finding
		for _, p := range policies {
			if !p.Policy.Spec.IsEnabled() || !p.Policy.On(it.Trigger) || done(p.Ref, f.ID) {
				continue
			}
			m := Match{PolicyRef: p.Ref, FindingID: f.ID, At: now, Mode: p.Policy.Spec.Mode}
			hit, err := p.Policy.Match(FindingOf(f, now), app)
			if err != nil {
				m.Outcome, m.Detail = OutcomeError, err.Error()
				res.Matches = append(res.Matches, m)
				continue
			}
			if !hit {
				continue
			}
			if p.Refuse != "" {
				m.Outcome, m.Detail = OutcomeRefused, p.Refuse
				res.Matches = append(res.Matches, m)
				continue
			}
			if why := p.Policy.overrules(f); why != "" {
				m.Outcome, m.Detail = OutcomeRefused, why
				res.Matches = append(res.Matches, m)
				continue
			}
			target := f
			if m.Mode != ModeEnforce {
				c := *f // a simulation tries the rules on a copy
				target = &c
			}
			wasActive := f.State.IsActive()
			events, err := domain.ApplyTriage(target, p.Policy.Spec.Actions.Request(target), p.Actor(), now)
			switch {
			case errors.Is(err, domain.ErrNothingToChange) || err == nil && len(events) == 0:
				m.Outcome = OutcomeNothing
			case err != nil:
				m.Outcome, m.Detail = OutcomeRefused, err.Error()
			case m.Mode != ModeEnforce:
				m.Outcome = OutcomeSimulated
			default:
				m.Outcome = OutcomeApplied
				res.Events[f.ID] = append(res.Events[f.ID], events...)
				if wasActive && !f.State.IsActive() {
					res.Decided[f.ID] = true
				}
			}
			res.Matches = append(res.Matches, m)
			if p.Policy.Spec.Stop && m.Mode == ModeEnforce {
				break
			}
		}
	}
	return res
}
