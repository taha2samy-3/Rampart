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
	Notify    bool // the policy asks to tell people about it
}

// Key names one policy on one finding.
type Key struct {
	PolicyRef string
	FindingID uuid.UUID
}

// Item is a finding and what happened to it in the scan.
type Item struct {
	Finding  *domain.Finding
	Trigger  string
	Reopened bool // it was fixed, and the scan reports it again
}

// newInBuild reports whether the CI gate counts the finding as new.
func (it Item) newInBuild() bool { return it.Trigger == TriggerCreated || it.Reopened }

// GateBlock is a policy that makes the CI gate fail, and why.
type GateBlock struct {
	PolicyRef string
	Reason    string
}

// Result is what a run of the policies gave.
type Result struct {
	Matches []Match
	// Events of each changed finding, by its id. The caller stores them with the finding, and gives it its new version.
	Events map[uuid.UUID][]*domain.FindingEvent
	// Decided are the findings a policy took out of the active states: they are not new for the CI gate.
	Decided map[uuid.UUID]bool
	// Blocked are the findings for which a policy fails the CI gate. The first policy to say so is kept.
	Blocked map[uuid.UUID]GateBlock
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
// what a policy did is not overruled by the next scan. failGate changes nothing on the finding, so it is judged again each
// time the finding is new in a build.
func Run(policies []Named, items []Item, app risk.AppInput, now time.Time, done func(ref string, finding uuid.UUID) bool) Result {
	res := Result{Decided: map[uuid.UUID]bool{}, Events: map[uuid.UUID][]*domain.FindingEvent{}, Blocked: map[uuid.UUID]GateBlock{}}
	for _, it := range items {
		f := it.Finding
		for _, p := range policies {
			if !p.Policy.Spec.IsEnabled() || !p.Policy.looksAt(it) {
				continue
			}
			actions := p.Policy.Spec.Actions
			gates := actions.FailGate != nil && it.newInBuild()
			if !gates && !actions.changes() && actions.Notify == nil {
				continue // it only fails the gate, and the finding is not new
			}
			acted := done(p.Ref, f.ID)
			if acted && !gates {
				continue
			}
			m := Match{PolicyRef: p.Ref, FindingID: f.ID, At: now, Mode: p.Policy.Spec.Mode}
			hit, err := p.Policy.Match(FindingOf(f, now), app)
			if acted { // only the gate is left to judge, and what the policy did stays recorded
				if err != nil {
					m.Outcome, m.Detail = OutcomeError, "policy condition evaluation failed"
					res.Matches = append(res.Matches, m)
					if p.Refuse == "" && m.Mode == ModeEnforce {
						res.block(f, p)
					}
					continue
				}
				if hit && p.Refuse == "" && m.Mode == ModeEnforce {
					res.block(f, p)
				}
				continue
			}
			if err != nil {
				m.Outcome, m.Detail = OutcomeError, err.Error()
				res.Matches = append(res.Matches, m)
				if gates && p.Refuse == "" && m.Mode == ModeEnforce {
					res.block(f, p)
				}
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
			var events []*domain.FindingEvent
			if actions.changes() {
				events, err = domain.ApplyTriage(target, actions.Request(target), p.Actor(), now)
			}
			unchanged := errors.Is(err, domain.ErrNothingToChange) || err == nil && len(events) == 0
			switch {
			case unchanged && actions.Notify == nil && !gates:
				m.Outcome = OutcomeNothing
			case unchanged && m.Mode == ModeEnforce:
				m.Outcome = OutcomeApplied
			case unchanged:
				m.Outcome = OutcomeSimulated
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
			if m.Outcome == OutcomeApplied {
				m.Notify = actions.Notify != nil
				if gates {
					res.block(f, p)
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

func (r *Result) block(f *domain.Finding, p Named) {
	if _, ok := r.Blocked[f.ID]; !ok {
		r.Blocked[f.ID] = GateBlock{PolicyRef: p.Ref, Reason: p.Policy.Spec.Actions.FailGate.Reason}
	}
}
