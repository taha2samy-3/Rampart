package automation

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

func TestParse_NotifyAndFailGate(t *testing.T) {
	for name, spec := range map[string]string{
		"notify alone":            `{"condition":"true","actions":{"notify":{}}}`,
		"notify with connectors":  `{"condition":"true","triggers":["finding.sla_breached"],"actions":{"notify":{"connectors":["slack","mail"],"message":"look"}}}`,
		"failGate alone":          `{"condition":"true","actions":{"failGate":{"reason":"r"}}}`,
		"failGate on a reopened":  `{"condition":"true","triggers":["finding.reopened"],"actions":{"failGate":{"reason":"r"}}}`,
		"failGate, still active":  `{"condition":"true","actions":{"failGate":{"reason":"r"},"setState":{"state":"affected","note":"n"}}}`,
		"failGate and a severity": `{"condition":"true","actions":{"failGate":{"reason":"r"},"setSeverity":{"severity":"low","reason":"r"}}}`,
	} {
		if _, err := Parse([]byte(spec)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct{ spec, want string }{
		"no action":              {`{"condition":"true","actions":{}}`, "at least one action"},
		"a reason is needed":     {`{"condition":"true","actions":{"failGate":{"reason":" "}}}`, "failGate needs a reason"},
		"a long reason":          {`{"condition":"true","actions":{"failGate":{"reason":"` + strings.Repeat("x", MaxMessageLen+1) + `"}}}`, "at most 1000"},
		"a gate has no deadline": {`{"condition":"true","triggers":["finding.sla_breached","finding.updated"],"actions":{"failGate":{"reason":"r"}}}`, "failGate needs the trigger"},
		"decided and blocked":    {`{"condition":"true","actions":{"failGate":{"reason":"r"},"setState":{"state":"out_of_scope","note":"n"}}}`, "contradict"},
		"an unnamed connector":   {`{"condition":"true","actions":{"notify":{"connectors":[""]}}}`, "distinct names"},
		"the same one twice":     {`{"condition":"true","actions":{"notify":{"connectors":["a","a"]}}}`, "distinct names"},
		"too many connectors":    {`{"condition":"true","actions":{"notify":{"connectors":["1","2","3","4","5","6","7","8","9","10","11"]}}}`, "at most 10"},
		"a long message":         {`{"condition":"true","actions":{"notify":{"message":"` + strings.Repeat("x", MaxMessageLen+1) + `"}}}`, "at most 1000"},
		"a misspelt field":       {`{"condition":"true","actions":{"notify":{"channel":"#a"}}}`, "unknown field"},
		"an unknown trigger":     {`{"condition":"true","triggers":["schedule"],"actions":{"notify":{}}}`, "finding.sla_breached"},
	} {
		if _, err := Parse([]byte(c.spec)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

const (
	blocks = `{"mode":"enforce","triggers":["finding.created","finding.reopened"],"condition":"true","actions":{"failGate":{"reason":"no new ones"}}}`
	tells  = `{"mode":"enforce","condition":"true","actions":{"notify":{}}}`
)

func TestRun_FailGateIsJudgedForWhatIsNew(t *testing.T) {
	always := func(string, uuid.UUID) bool { return true }
	for name, c := range map[string]struct {
		spec     string
		trigger  string
		reopened bool
		done     func(string, uuid.UUID) bool
		blocked  bool
		recorded bool
	}{
		"a new finding":                    {blocks, TriggerCreated, false, never, true, true},
		"a fixed one that is back":         {blocks, TriggerUpdated, true, never, true, true},
		"it acted before, and is back":     {blocks, TriggerUpdated, true, always, true, false},
		"only changed":                     {blocks, TriggerUpdated, false, never, false, false},
		"a deadline":                       {blocks, TriggerBreached, false, never, false, false},
		"a simulation":                     {strings.Replace(blocks, "enforce", "simulate", 1), TriggerCreated, false, never, false, true},
		"a simulation of one that is back": {strings.Replace(blocks, "enforce", "simulate", 1), TriggerUpdated, true, always, false, false},
		"no match":                         {strings.Replace(blocks, `"true"`, `"false"`, 1), TriggerCreated, false, never, false, false},
		"updated is not new, even asked":   {strings.Replace(blocks, `"finding.reopened"`, `"finding.updated"`, 1), TriggerUpdated, false, never, false, false},
	} {
		f := open(nil)
		res := Run([]Named{named(t, "ns/gate", c.spec)}, []Item{{Finding: f, Trigger: c.trigger, Reopened: c.reopened}}, risk.AppInput{}, at, c.done)
		b, blocked := res.Blocked[f.ID]
		if blocked != c.blocked || len(res.Matches) == 1 != c.recorded {
			t.Errorf("%s: blocked %v, matches %+v", name, blocked, res.Matches)
		}
		if blocked && (b.PolicyRef != "ns/gate" || b.Reason != "no new ones") {
			t.Errorf("%s: %+v", name, b)
		}
		if len(res.Events) != 0 || f.State != domain.StateOpen {
			t.Errorf("%s: failGate changed the finding", name)
		}
	}
}

func TestRun_TheFirstPolicyThatFailsTheGateIsKept(t *testing.T) {
	f := open(nil)
	res := Run([]Named{named(t, "a", blocks), named(t, "b", strings.Replace(blocks, "no new ones", "other", 1))}, created(f), risk.AppInput{}, at, never)
	if len(res.Blocked) != 1 || res.Blocked[f.ID].PolicyRef != "a" || len(res.Matches) != 2 {
		t.Errorf("%+v", res)
	}
}

func TestRun_NotifyIsAskedOnlyForWhatWasDone(t *testing.T) {
	refused := named(t, "p", tells)
	refused.Refuse = "this tenant has no connector x"
	for name, c := range map[string]struct {
		p       Named
		outcome string
		notify  bool
	}{
		"enforced":                          {named(t, "p", tells), OutcomeApplied, true},
		"simulated":                         {named(t, "p", strings.Replace(tells, "enforce", "simulate", 1)), OutcomeSimulated, false},
		"refused":                           {refused, OutcomeRefused, false},
		"the rest is as wanted":             {named(t, "p", `{"mode":"enforce","condition":"true","actions":{"notify":{},"addTags":["old"]}}`), OutcomeApplied, true},
		"the decision is refused":           {named(t, "p", `{"mode":"enforce","condition":"true","actions":{"notify":{},"setSeverity":{"severity":"low","reason":"r"}}}`), OutcomeRefused, false},
		"nothing to change, nobody to tell": {named(t, "p", `{"mode":"enforce","condition":"true","actions":{"addTags":["old"]}}`), OutcomeNothing, false},
	} {
		why := "a person's"
		f := open(func(f *domain.Finding) { f.Tags, f.SeverityOverrideReason = []string{"old"}, &why })
		res := Run([]Named{c.p}, created(f), risk.AppInput{}, at, never)
		if len(res.Matches) != 1 || res.Matches[0].Outcome != c.outcome || res.Matches[0].Notify != c.notify {
			t.Errorf("%s: %+v", name, res.Matches)
		}
	}
}

func TestRun_TriggersOfAReopenedFinding(t *testing.T) {
	for trigger, want := range map[string]int{TriggerReopened: 1, TriggerUpdated: 1, TriggerCreated: 0, TriggerBreached: 0} {
		p := named(t, "p", `{"mode":"enforce","triggers":["`+trigger+`"],"condition":"true","actions":{"notify":{}}}`)
		if res := Run([]Named{p}, []Item{{Finding: open(nil), Trigger: TriggerUpdated, Reopened: true}}, risk.AppInput{}, at, never); len(res.Matches) != want {
			t.Errorf("%s: %d matches, want %d", trigger, len(res.Matches), want)
		}
	}
}
