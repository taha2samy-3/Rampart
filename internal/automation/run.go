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

// Item is a finding and what happened to it in the scan.
type Item struct {
	Finding *domain.Finding
	Trigger string
}

// Result is what a run of the policies gave. Events and the changed findings are for the caller to store together.
type Result struct {
	Matches []Match
	Events  []*domain.FindingEvent
	// Decided are the findings a policy took out of the active states: they are not new for the CI gate.
	Decided map[uuid.UUID]bool
	Changed map[uuid.UUID]bool
}

// Sort puts the policies in the order they run: by priority, then by name.
func Sort(ps []Named) {
	slices.SortStableFunc(ps, func(a, b Named) int {
		return cmp.Or(cmp.Compare(a.Policy.Spec.Priority, b.Policy.Spec.Priority), cmp.Compare(a.Ref, b.Ref))
	})
}

// Run evaluates the policies, in order, on each finding of an application, and changes the findings that enforced ones
// match. Each policy sees what those before it did.
//
// done reports whether a policy was already enforced on a finding. It acts once per finding, so that a person who undoes
// what a policy did is not overruled by the next scan.
func Run(policies []Named, items []Item, app risk.AppInput, now time.Time, done func(ref string, finding uuid.UUID) bool) Result {
	res := Result{Decided: map[uuid.UUID]bool{}, Changed: map[uuid.UUID]bool{}}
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
				f.Version++
				res.Events = append(res.Events, events...)
				res.Changed[f.ID] = true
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
