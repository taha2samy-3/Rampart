package query

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/compliance"
	"rampart/internal/store"
)

// G3, D194: an SLSA Build track control reads the newest verified provenance of each application in scope.
func TestReadBuildLevel(t *testing.T) {
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	lv := func(m map[uuid.UUID]int) map[uuid.UUID]store.AppBuildLevel {
		out := map[uuid.UUID]store.AppBuildLevel{}
		for k, v := range m {
			out[k] = store.AppBuildLevel{Level: v}
		}
		return out
	}
	cases := []struct {
		name     string
		level    int
		apps     []uuid.UUID
		levels   map[uuid.UUID]int
		kept     bool
		oneApp   bool
		status   compliance.Status
		assessed int
		reason   string
	}{
		{"no store", 2, []uuid.UUID{a}, nil, false, false, compliance.StatusNotAssessed, 0, "does not keep build provenance"},
		{"no application in scope", 2, nil, map[uuid.UUID]int{a: 3}, true, false, compliance.StatusNotAssessed, 0, "No application is in this framework's scope"},
		{"none has provenance", 1, []uuid.UUID{a, b}, nil, true, false, compliance.StatusNotAssessed, 0, "No verified build provenance in the last 30 days"},
		{"all reach it", 2, []uuid.UUID{a, b}, map[uuid.UUID]int{a: 2, b: 3}, true, false, compliance.StatusClear, 2, "all 2 applications reaches Build L2"},
		{"one application reaches it", 3, []uuid.UUID{a}, map[uuid.UUID]int{a: 3}, true, true, compliance.StatusClear, 1, "Its newest verified provenance reaches Build L3"},
		{"one is below", 3, []uuid.UUID{a, b, c}, map[uuid.UUID]int{a: 3, b: 2, c: 1}, true, false, compliance.StatusOpen, 3, "2 applications have their newest verified provenance below Build L3 (the lowest is L1)"},
		{"below, one application", 3, []uuid.UUID{a}, map[uuid.UUID]int{a: 2}, true, true, compliance.StatusOpen, 1, "Its newest verified provenance is Build L2, below L3"},
		{"below wins over not assessed", 2, []uuid.UUID{a, b}, map[uuid.UUID]int{a: 1}, true, false, compliance.StatusOpen, 1, "1 application has its"},
		{"some have none", 1, []uuid.UUID{a, b, c}, map[uuid.UUID]int{a: 1}, true, false, compliance.StatusNotAssessed, 1, "reached in 1 of 3 applications. The other 2 had no"},
		{"one has none", 1, []uuid.UUID{a, b}, map[uuid.UUID]int{a: 2}, true, false, compliance.StatusNotAssessed, 1, "The other one had no"},
		{"an application out of scope does not count", 2, []uuid.UUID{a}, map[uuid.UUID]int{a: 2, b: 1}, true, false, compliance.StatusClear, 1, "reaches Build L2"},
		{"exactly the level", 1, []uuid.UUID{a}, map[uuid.UUID]int{a: 1}, true, false, compliance.StatusClear, 1, "reaches Build L1"},
	}
	for _, tc := range cases {
		cs := ControlStatus{TotalApps: len(tc.apps)}
		readBuildLevel(&cs, tc.level, tc.apps, lv(tc.levels), tc.kept, 30, tc.oneApp)
		if cs.Status != string(tc.status) || cs.AssessedApps != tc.assessed || !strings.Contains(cs.Reason, tc.reason) {
			t.Errorf("%s: %s %d %q", tc.name, cs.Status, cs.AssessedApps, cs.Reason)
		}
		if cs.Open != 0 {
			t.Errorf("%s: a build level is not a finding: open %d", tc.name, cs.Open)
		}
		if (cs.AssessedApps > 0) != (len(cs.Evidence) == 1) {
			t.Errorf("%s: evidence %v", tc.name, cs.Evidence)
		}
	}
}
