package store_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// D221: a day keeps how many components are direct, how many have a vulnerability and how many are in each licence group, and
// they are the numbers of the inventory. A licence or a policy finding on a package is not a vulnerability of it.
func TestSnapshotComponentCounts_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	now := time.Now().UTC().Truncate(time.Microsecond)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "cnt-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: now}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(sys.CreateTenant(ctx, tn))
	seedFindings(t, ctx, app, tn.ID, 0)
	shop, err := app.LookupApplication(ctx, tn.ID, "shop")
	must(err)
	asset, err := app.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	must(err)
	run := &domain.IngestRun{ID: uuid.New(), TenantID: tn.ID, ApplicationID: shop.ID, AssetID: asset.ID, Track: "main", ScannerFamily: "cyclonedx",
		Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: now}
	must(app.CreateIngestRun(ctx, run))

	for name, spec := range map[string]string{"permissive": `{"licenses":["MIT"]}`, "copyleft": `{"licenses":["GPL-3.0-only"]}`, "unused": `{"licenses":["Apache-2.0"]}`} {
		must(sys.SaveTenantPolicy(ctx, tn.ID, domain.LicenseGroupKind, apply.PolicyObject{Namespace: "ns", Name: name, Spec: []byte(spec), Generation: 1}))
	}
	comp := func(name, version string, direct bool, licenses ...string) domain.SBOMComponent {
		base := "pkg:npm/" + name
		return domain.SBOMComponent{TenantID: tn.ID, Ref: base + "@" + version, Purl: base + "@" + version, PurlBase: base, Name: name, Version: version, Direct: direct, Licenses: licenses}
	}
	comps := []domain.SBOMComponent{
		comp("vulnerable", "1.0.0", true, "MIT"),
		comp("vulnerable", "2.0.0", false, "MIT"), // the inventory places a finding by package, so both versions show it
		comp("banned", "1.0.0", true, "GPL-3.0-only"),
		comp("fixed", "1.0.0", false, "MIT"),
		comp("two-licences", "1.0.0", false, "MIT", "GPL-3.0-only"),
		comp("unmaintained", "1.0.0", false),
		comp("elsewhere", "1.0.0", false, "not a licence"),
	}
	id := uuid.New()
	for i := range comps {
		comps[i].SBOMID = id
	}
	must(app.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: run.ID, Track: "main", Format: "cyclonedx",
		SpecVersion: "1.5", ComponentCount: len(comps), CreatedAt: now}, comps))

	finding := func(rule, pkg, track string, category domain.FindingCategory, state domain.FindingState) {
		t.Helper()
		f := &domain.Finding{ID: uuid.New(), TenantID: tn.ID, FindingKey: rule, DedupScope: "shop:" + track, AssetID: asset.ID, ApplicationID: shop.ID, Track: track,
			RuleScannerFamily: "x", RuleID: rule, Title: rule, Category: category, Severity: domain.SeverityHigh, ToolSeverity: "high",
			State: state, FirstSeen: now, LastSeen: now, OccurrenceCount: 1, Version: 1, CreatedAt: now, UpdatedAt: now}
		must(app.UpsertFindings(ctx, tn.ID, []*domain.Finding{f}))
		must(app.UpsertOccurrences(ctx, []*domain.Occurrence{{ID: uuid.New(), TenantID: tn.ID, FindingID: f.ID, IngestRunID: run.ID, ScanSourceID: run.ScanSourceID,
			AssetID: asset.ID, Track: track, OccurrenceKey: rule, ScannerFamily: "x", ScannerName: "x",
			Location: domain.Location{Package: &domain.PackageLocation{PurlBase: "pkg:npm/" + pkg, InstalledVersion: "1.0.0"}},
			Present:  true, SeenCount: 1, FirstSeen: now, LastSeen: now}}))
	}
	finding("CVE-1", "vulnerable", "main", domain.CategorySCA, domain.StateOpen)
	finding("CVE-2", "vulnerable", "main", domain.CategoryContainer, domain.StateOpen) // two on one package are one vulnerable component
	finding("CVE-3", "fixed", "main", domain.CategorySCA, domain.StateFixed)
	finding("CVE-4", "elsewhere", "dev", domain.CategorySCA, domain.StateOpen) // open in a track whose SBOM does not list it
	finding("no-gpl", "banned", "main", domain.CategoryLicense, domain.StateOpen)
	finding("too-old", "unmaintained", "main", domain.CategorySupplyChain, domain.StateOpen)

	yesterday := now.Add(-24 * time.Hour).Format("2006-01-02") // a row of the version before the columns
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO tenant_snapshot (id, tenant_id, snapshot_date, components_total) VALUES ($1, $2, $3::date, 9)`, uuid.New(), tn.ID, yesterday); err != nil {
		t.Fatal(err)
	}
	_, err = app.TakeSnapshots(ctx, tn.ID, now)
	must(err)

	for name, of := range map[string]*uuid.UUID{"tenant": nil, "application": &shop.ID} {
		rows, err := app.ListSnapshots(ctx, tn.ID, of, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %d rows %v", name, len(rows), err)
		}
		s := rows[0]
		if s.ComponentsTotal != 7 || s.ComponentsDirect == nil || *s.ComponentsDirect != 2 || s.ComponentsVulnerable == nil || *s.ComponentsVulnerable != 2 || s.LicenseGroups == nil {
			t.Fatalf("%s: %+v direct %v vulnerable %v", name, s, s.ComponentsDirect, s.ComponentsVulnerable)
		}
		for group, want := range map[string]int{"ns/permissive": 4, "ns/copyleft": 2, "ns/unused": 0} {
			if got, ok := (*s.LicenseGroups)[group]; !ok || got != want {
				t.Errorf("%s: %s has %d (kept %v), want %d", name, group, got, ok, want)
			}
		}
	}

	inv, _, err := app.ListInventoryComponents(ctx, tn.ID, store.ComponentQuery{Limit: 100})
	must(err)
	vulnerable := 0
	for _, c := range inv {
		if c.Vulnerabilities > 0 {
			vulnerable++
		}
		if want := map[string]int{"vulnerable": 2}[c.Name]; c.Vulnerabilities != want {
			t.Errorf("the inventory gives %s %d vulnerabilities, want %d", c.Name, c.Vulnerabilities, want)
		}
	}
	if vulnerable != 2 {
		t.Errorf("the inventory shows %d vulnerable components, the snapshot 2", vulnerable)
	}
	risk, err := app.ListPackageRisk(ctx, tn.ID, asset.ID, "main")
	must(err)
	if len(risk) != 1 || risk[0].PurlBase != "pkg:npm/vulnerable" || risk[0].High != 2 {
		t.Errorf("the graph marks a package by its vulnerabilities only: %+v", risk)
	}

	if rows, err := app.ListSnapshots(ctx, tn.ID, nil, 1); err != nil || len(rows) != 1 {
		t.Errorf("one day is today only: %d rows %v", len(rows), err)
	}
	rows, err := app.ListSnapshots(ctx, tn.ID, nil, 2)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%d rows %v", len(rows), err)
	}
	old := rows[1]
	body, err := json.Marshal(old)
	must(err)
	if old.ComponentsTotal != 9 || old.ComponentsDirect != nil || old.ComponentsVulnerable != nil || old.LicenseGroups != nil ||
		!strings.Contains(string(body), `"components_direct":null`) || !strings.Contains(string(body), `"license_groups":null`) {
		t.Errorf("a day from before the columns says that it does not know, not zero: %s", body)
	}
	var _ store.SnapshotTaker = app
}
