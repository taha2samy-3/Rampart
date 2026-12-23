package query

import (
	"testing"

	"rampart/internal/domain"
	"rampart/internal/query/grammar"
)

// decision:<name> finds the findings of one row of the table, and decision:none those that no row holds for (D239).
func TestDecisionFilter(t *testing.T) {
	act, none := &domain.Finding{Decision: "act", Track: "main"}, &domain.Finding{Track: "main"}
	for q, want := range map[string][2]bool{"decision:act": {true, false}, "decision:none": {false, true}, "-decision:act": {false, true}, "decision:act,none": {true, true}, "decision:track": {false, false}} {
		p, err := grammar.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := [2]bool{matchesQuery(act, p), matchesQuery(none, p)}; got != want {
			t.Errorf("%s: %v, not %v", q, got, want)
		}
	}
}
