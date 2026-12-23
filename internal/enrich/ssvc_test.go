package enrich_test

import (
	"testing"

	"rampart/internal/enrich"
)

// What CISA published is read as it is; anything else is no answer, never a guess (D239).
func TestParseSSVC(t *testing.T) {
	type v = enrich.SSVC
	for name, c := range map[string]struct {
		raw  string
		want v
	}{
		"as published":     {`{"id":"CVE-2026-1","role":"CISA Coordinator","options":[{"Exploitation":"poc"},{"Automatable":"yes"},{"Technical Impact":"total"}],"version":"2.0.3"}`, v{Automatable: "yes", TechnicalImpact: "total"}},
		"other case":       {`{"options":[{"Automatable":" No "},{"Technical Impact":"Partial"}]}`, v{Automatable: "no", TechnicalImpact: "partial"}},
		"in one object":    {`{"options":[{"Automatable":"no","Technical Impact":"total"}]}`, v{Automatable: "no", TechnicalImpact: "total"}},
		"half an answer":   {`{"options":[{"Automatable":"no"}]}`, v{Automatable: "no"}},
		"unknown values":   {`{"options":[{"Automatable":"maybe"},{"Technical Impact":""}]}`, v{}},
		"no options":       {`{"id":"CVE-2026-1"}`, v{}},
		"options not text": {`{"options":[{"Automatable":true}]}`, v{}},
		"broken":           {`{"options":[`, v{}},
		"nothing":          {``, v{}},
	} {
		if got := enrich.ParseSSVC([]byte(c.raw)); got != c.want {
			t.Errorf("%s: %+v, not %+v", name, got, c.want)
		}
	}
}

// One vulnerability may have two records, under its CVE and an alias: the worse answer counts, in either order.
func TestSetSSVC_TheWorseAnswerCounts(t *testing.T) {
	a, b := enrich.SSVC{Automatable: "yes", TechnicalImpact: "partial"}, enrich.SSVC{Automatable: "no", TechnicalImpact: "total"}
	for _, order := range [][]enrich.SSVC{{a, b}, {b, a}, {a, {}, b}} {
		s := enrich.NewFeedStore()
		for _, v := range order {
			s.SetSSVC("cve-2026-1", v)
		}
		if got, ok := s.GetSSVC(" CVE-2026-1"); !ok || got != (enrich.SSVC{Automatable: "yes", TechnicalImpact: "total"}) {
			t.Errorf("%v: %+v %v", order, got, ok)
		}
	}
	s := enrich.NewFeedStore()
	s.SetSSVC("CVE-2026-2", enrich.SSVC{TechnicalImpact: "partial"})
	s.SetSSVC("CVE-2026-2", enrich.SSVC{Automatable: "no"})
	if got, _ := s.GetSSVC("CVE-2026-2"); got != (enrich.SSVC{Automatable: "no", TechnicalImpact: "partial"}) {
		t.Errorf("two halves: %+v", got)
	}
	s.SetSSVC("CVE-2026-3", enrich.SSVC{})
	if _, ok := s.GetSSVC("CVE-2026-3"); ok {
		t.Error("no answer was recorded as one")
	}
}
