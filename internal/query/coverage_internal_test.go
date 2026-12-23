package query

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/store"
)

// tenantCoverage reads categories as the compliance page does (B6): the built-in family map, a parser id, then what
// the tenant knows; "secrets" is the "secret" column; the last scan is the latest of any family.
func TestTenantCoverageCategories(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	a, b, c, d := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	apps := []store.ApplicationCoverageRow{
		{ApplicationID: a, Name: "a", CoveredCategories: []string{"container"}}, // stale input is not kept
		{ApplicationID: b, Name: "b"},
		{ApplicationID: c, Name: "c", Team: "t-c"},
		{ApplicationID: d, Name: "d"},
	}
	scans := []store.ScanEvidence{
		{App: a, Family: "Trivy", At: now.Add(-48 * time.Hour)}, // case does not matter: sca, container, iac, secret
		{App: a, Family: "semgrep", At: now.Add(-time.Hour)},
		{App: b, Family: "cluster:dependencycheck", At: now}, // a parser id: sca
		{App: c, Family: "acme-scanner", At: now},            // the tenant's own: what it found ("secrets")
		{App: d, Family: "unknown-tool", At: now},            // nothing knows it: evidences nothing, but it ran
		{App: uuid.New(), Family: "trivy", At: now},          // an application not listed: ignored
	}
	extra := map[string][]string{"acme-scanner": {"secrets", "sast"}}
	got := tenantCoverage(apps, scans, extra)
	if len(got) != 4 {
		t.Fatalf("rows: %d", len(got))
	}
	want := []struct {
		covered, missing []string
		last             *time.Time
	}{
		{[]string{"container", "sast", "sca", "secret"}, []string{}, timePtr(now.Add(-time.Hour))},
		{[]string{"sca"}, []string{"container", "sast", "secret"}, timePtr(now)},
		{[]string{"sast", "secret"}, []string{"container", "sca"}, timePtr(now)},
		{[]string{}, []string{"container", "sast", "sca", "secret"}, timePtr(now)},
	}
	for i, w := range want {
		g := got[i]
		if !slices.Equal(g.CoveredCategories, w.covered) || !slices.Equal(g.MissingCategories, w.missing) {
			t.Errorf("%s: covered %v missing %v, want %v %v", g.Name, g.CoveredCategories, g.MissingCategories, w.covered, w.missing)
		}
		if g.LastScanAt == nil || !g.LastScanAt.Equal(*w.last) {
			t.Errorf("%s: last scan %v, want %v", g.Name, g.LastScanAt, *w.last)
		}
	}
	if got[2].Team != "t-c" {
		t.Errorf("the owners are carried: %+v", got[2])
	}

	// No scans at all: every application misses everything, with no last scan, and never a nil list.
	for _, g := range tenantCoverage(apps, nil, nil) {
		if len(g.CoveredCategories) != 0 || g.CoveredCategories == nil || len(g.MissingCategories) != 4 || g.LastScanAt != nil {
			t.Errorf("%s with no scans: %+v", g.Name, g)
		}
	}
	if out := tenantCoverage(nil, scans, extra); out == nil || len(out) != 0 {
		t.Errorf("no applications: %v", out)
	}
}

func timePtr(v time.Time) *time.Time { return &v }
