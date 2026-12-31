package store

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// Each finding says where to look for it, in the words of what was scanned.
func TestPlaceOf(t *testing.T) {
	for want, l := range map[string]domain.Location{
		"src/a.go:12":             {Code: &domain.CodeLocation{FilePath: "src/a.go", StartLine: 12}},
		"src/b.go":                {Code: &domain.CodeLocation{FilePath: "src/b.go"}},
		"GET https://acme.test/x": {Web: &domain.WebLocation{Method: "GET", NormalizedURL: "https://acme.test/x"}},
		"https://acme.test/y":     {Web: &domain.WebLocation{NormalizedURL: "https://acme.test/y"}},
		"aws_s3_bucket.logs":      {Resource: &domain.ResourceLocation{Address: "aws_s3_bucket.logs", Key: "k"}},
		"apps/v1/Deployment/web":  {Resource: &domain.ResourceLocation{Key: "apps/v1/Deployment/web"}},
		"registry.test/web:1":     {Image: "registry.test/web:1", Package: &domain.PackageLocation{ManifestPath: "go.mod"}},
		"web/package-lock.json":   {Package: &domain.PackageLocation{ManifestPath: "web/package-lock.json"}},
		"the asset":               {Code: &domain.CodeLocation{}, Web: &domain.WebLocation{}, Resource: &domain.ResourceLocation{}, Package: &domain.PackageLocation{}},
	} {
		if got := placeOf(l, "the asset"); got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
	if got := placeOf(domain.Location{}, ""); got != "" {
		t.Errorf("without anything: %q", got)
	}
}

func TestReportFinding(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cve := "CVE-2026-1"
	f := &domain.Finding{ID: uuid.New(), Title: "T", RiskScore: 7, RuleID: "r", RuleScannerFamily: "sarif:semgrep", Severity: domain.SeverityHigh, Category: domain.CategorySCA,
		FirstSeen: at, KEV: true, SLADue: &at, SLAPausedAt: &at, VulnerabilityID: &cve, Location: domain.Location{Package: &domain.PackageLocation{PurlBase: "pkg:npm/x", InstalledVersion: "1", FixedVersion: "2"}}}
	r := reportFinding(f, "Shop", "repo")
	if r.Band != "low" || r.Tool != "Semgrep" || r.CVE != cve || r.Package != "pkg:npm/x 1" || r.Fixed != "2" || r.Place != "repo" || !r.Paused || !r.Exploited || r.Application != "Shop" ||
		r.Kind != "sca" || r.Severity != "high" || r.Stored != f || r.ID != f.ID {
		t.Errorf("%+v", r)
	}
	f.RiskBand, f.SLAPausedAt, f.VulnerabilityID, f.Location = "critical", nil, nil, domain.Location{}
	if r := reportFinding(f, "", ""); r.Band != "critical" || r.Paused || r.CVE != "" || r.Package != "" {
		t.Errorf("%+v", r)
	}
}
