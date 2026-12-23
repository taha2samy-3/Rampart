package automation

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

var at = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func named(t *testing.T, ref, spec string) Named {
	t.Helper()
	p, err := Parse([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	return Named{Ref: ref, Policy: p}
}

func open(change func(*domain.Finding)) *domain.Finding {
	f := &domain.Finding{ID: uuid.New(), State: domain.StateOpen, Severity: domain.SeverityHigh, Category: domain.CategorySAST, Version: 1, FirstSeen: at}
	if change != nil {
		change(f)
	}
	return f
}

func never(string, uuid.UUID) bool { return false }

func created(f *domain.Finding) []Item { return []Item{{Finding: f, Trigger: TriggerCreated}} }

const decide = `"actions":{"setState":{"state":"out_of_scope","note":"test code"}}`

func TestRun_ASimulationChangesNothing(t *testing.T) {
	f := open(func(f *domain.Finding) { f.Tags = []string{"old"} })
	before := *f
	res := Run([]Named{named(t, "ns/p", `{"condition":"true","actions":{"setState":{"state":"out_of_scope","note":"n"},"addTags":["a"],"setOwner":"b@example.com"}}`)},
		created(f), risk.AppInput{}, at, never)
	if len(res.Matches) != 1 || res.Matches[0].Outcome != OutcomeSimulated || len(res.Events) != 0 || len(res.Changed) != 0 || len(res.Decided) != 0 {
		t.Fatalf("result: %+v", res)
	}
	if f.State != before.State || f.Version != 1 || f.Owner != "" || !slices.Equal(f.Tags, []string{"old"}) || f.StateReason != "" {
		t.Errorf("the finding changed: %+v", f)
	}
}

func TestRun_AnEnforcedPolicyDecidesAndSaysWho(t *testing.T) {
	f := open(nil)
	res := Run([]Named{named(t, "cluster:p", `{"condition":"finding.category == 'sast'","mode":"enforce",`+decide+`}`)}, created(f), risk.AppInput{}, at, never)
	if f.State != domain.StateOutOfScope || f.PreviousState != domain.StateOpen || f.StateReason != "test code" || f.Version != 2 || !res.Decided[f.ID] || !res.Changed[f.ID] {
		t.Errorf("finding %+v, result %+v", f, res)
	}
	if len(res.Events) != 1 || res.Events[0].Actor != "policy:cluster:p" {
		t.Errorf("events: %+v", res.Events)
	}
}

func TestRun_OrderPriorityAndStop(t *testing.T) {
	mk := func(ref, extra, tag string) Named {
		return named(t, ref, `{"condition":"true","mode":"enforce"`+extra+`,"actions":{"addTags":["`+tag+`"]}}`)
	}
	run := func(ps ...Named) []string {
		Sort(ps)
		var refs []string
		for _, m := range Run(ps, created(open(nil)), risk.AppInput{}, at, never).Matches {
			refs = append(refs, m.PolicyRef)
		}
		return refs
	}
	if got := run(mk("b", "", "b"), mk("c", `,"priority":5`, "c"), mk("a", "", "a")); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("order: %v", got)
	}
	if got := run(mk("a", `,"stop":true`, "a"), mk("b", "", "b")); !slices.Equal(got, []string{"a"}) {
		t.Errorf("stop: %v", got)
	}
	// A simulation must not change what the enforced policies do.
	sim := named(t, "a", `{"condition":"true","stop":true,"actions":{"addTags":["a"]}}`)
	if got := run(sim, mk("b", "", "b")); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("a simulation stopped an enforced policy: %v", got)
	}
}

func TestRun_ALaterPolicySeesWhatAnEarlierOneDid(t *testing.T) {
	f := open(nil)
	res := Run([]Named{
		named(t, "a", `{"condition":"true","mode":"enforce","actions":{"addTags":["legacy"]}}`),
		named(t, "b", `{"condition":"'legacy' in finding.tags","mode":"enforce","actions":{"setOwner":"legacy@example.com"}}`),
	}, created(f), risk.AppInput{}, at, never)
	if f.Owner != "legacy@example.com" || len(res.Matches) != 2 {
		t.Errorf("finding %+v, matches %+v", f, res.Matches)
	}
}

func TestRun_WhatIsSkipped(t *testing.T) {
	for name, c := range map[string]struct {
		spec, trigger string
		done          bool
	}{
		"switched off":     {`{"enabled":false,"condition":"true","mode":"enforce",` + decide + `}`, TriggerCreated, false},
		"another trigger":  {`{"condition":"true","mode":"enforce",` + decide + `}`, TriggerUpdated, false},
		"no match":         {`{"condition":"false","mode":"enforce",` + decide + `}`, TriggerCreated, false},
		"already enforced": {`{"condition":"true","mode":"enforce",` + decide + `}`, TriggerCreated, true},
	} {
		f := open(nil)
		res := Run([]Named{named(t, "p", c.spec)}, []Item{{f, c.trigger}}, risk.AppInput{}, at, func(string, uuid.UUID) bool { return c.done })
		if len(res.Matches) != 0 || f.State != domain.StateOpen {
			t.Errorf("%s: %+v, state %s", name, res.Matches, f.State)
		}
	}
}

func TestRun_OutcomesThatAreNotAChange(t *testing.T) {
	enforce := func(cond, actions string) string {
		return `{"condition":"` + cond + `","mode":"enforce","actions":` + actions + `}`
	}
	for name, c := range map[string]struct {
		spec string
		f    *domain.Finding
		want string
	}{
		"undecided condition": {enforce("finding.cwes[0] == 1", `{"addTags":["x"]}`), open(nil), OutcomeError},
		"already there":       {enforce("true", `{"addTags":["x"]}`), open(func(f *domain.Finding) { f.Tags = []string{"x"} }), OutcomeNothing},
		"tags are full": {enforce("true", `{"addTags":["x"]}`), open(func(f *domain.Finding) {
			for i := range domain.MaxTags {
				f.Tags = append(f.Tags, string(rune('a'+i/26))+string(rune('a'+i%26)))
			}
		}), OutcomeRefused},
	} {
		tags := slices.Clone(c.f.Tags)
		res := Run([]Named{named(t, "p", c.spec)}, created(c.f), risk.AppInput{}, at, never)
		if len(res.Matches) != 1 || res.Matches[0].Outcome != c.want || len(res.Events) != 0 || c.f.Version != 1 || !slices.Equal(tags, c.f.Tags) {
			t.Errorf("%s: %+v, version %d, tags %v", name, res.Matches, c.f.Version, c.f.Tags)
		}
	}
}
