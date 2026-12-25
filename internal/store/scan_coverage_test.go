package store_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
)

// D101: the application detail counts open findings by category and band, and says what each scanner family
// produced, from PostgreSQL as the application role.
func TestApplicationDetailCoverageData_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "cv-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	seedFindings(t, ctx, appStore, tn.ID, 20) // semgrep, sast; every fifth one fixed
	app, err := appStore.LookupApplication(ctx, tn.ID, "shop")
	if err != nil || app == nil {
		t.Fatalf("app: %v", err)
	}
	d, err := appStore.ApplicationDetail(ctx, tn.ID, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	open := 0
	for _, n := range d.OpenByCategory["sast"] {
		open += n
	}
	if open != 16 || len(d.OpenByCategory) != 1 {
		t.Fatalf("want 16 open sast findings and no other category, got %v", d.OpenByCategory)
	}
	if cats := d.FamilyCategories["semgrep"]; len(cats) != 1 || cats[0] != "sast" {
		t.Fatalf("semgrep produced sast: %v", d.FamilyCategories)
	}
}

// D258: the application says how many of its open dependency findings are in images, and of which type a scanned asset is.
func TestApplicationDetail_PackagesOnImages_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	now := time.Now().UTC()
	tn := &domain.Tenant{ID: uuid.New(), Slug: "ci-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: now}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	app := &domain.Application{ID: uuid.New(), TenantID: tn.ID, Slug: "shop", Name: "Shop", BusinessCriticality: "high", Lifecycle: "production", CreatedAt: now}
	if err := appStore.CreateApplication(ctx, app); err != nil {
		t.Fatal(err)
	}
	var batch []*domain.Finding
	for i, c := range []struct {
		asset    domain.AssetType
		category domain.FindingCategory
		state    domain.FindingState
	}{
		{domain.AssetImage, domain.CategorySCA, domain.StateOpen}, {domain.AssetImage, domain.CategorySCA, domain.StateFixed},
		{domain.AssetImage, domain.CategorySecret, domain.StateOpen}, {domain.AssetRepository, domain.CategorySCA, domain.StateOpen},
	} {
		asset := &domain.Asset{ID: uuid.New(), TenantID: tn.ID, ApplicationID: &app.ID, Type: c.asset, Key: fmt.Sprintf("asset-%d", i), DisplayName: "a", Active: true, FirstSeen: now, LastSeen: now}
		if err := appStore.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		batch = append(batch, &domain.Finding{
			ID: uuid.New(), TenantID: tn.ID, FindingKey: fmt.Sprintf("img-%d", i), DedupScope: "shop:main", AssetID: asset.ID, ApplicationID: app.ID, Track: "main",
			RuleScannerFamily: "trivy", RuleID: "r", Title: "t", Category: c.category, Severity: domain.SeverityHigh, ToolSeverity: "HIGH", State: c.state,
			FirstSeen: now, LastSeen: now, OccurrenceCount: 1, Version: 1, CreatedAt: now, UpdatedAt: now,
		})
	}
	if err := appStore.UpsertFindings(ctx, tn.ID, batch); err != nil {
		t.Fatal(err)
	}
	d, err := appStore.ApplicationDetail(ctx, tn.ID, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(bands map[string]int) (n int) {
		for _, v := range bands {
			n += v
		}
		return n
	}
	if sum(d.OpenPackagesOnImages) != 1 || sum(d.OpenByCategory["sca"]) != 2 || sum(d.OpenByCategory["secret"]) != 1 {
		t.Errorf("on images %v, by category %v", d.OpenPackagesOnImages, d.OpenByCategory)
	}
}

// The two linters end to end, with the real modules (D258): what they find is stored without the secrets, a report with a file
// that was not checked closes nothing, and a clean one closes everything.
func TestLinters_EndToEnd_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join("..", "testdata", "reports", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct {
		name, found, unchecked, clean, secret string
		created                               int
	}{
		{"actionlint", read("actionlint/workflows-1.7.12.json"),
			`[{"message":"could not parse as YAML: x","filepath":".github/workflows/bad.yml","line":1,"column":0,"kind":"syntax-check"}]`, `[]`, "not-a-real-pass", 4},
		{"eslint", read("eslint/with-metadata-10.json"),
			`[{"filePath":"/srv/ci/shop/src/bad.js","messages":[{"ruleId":null,"fatal":true,"severity":2,"message":"Parsing error","line":1}]}]`,
			`[{"filePath":"/srv/ci/shop/src/bad.js","messages":[]}]`, "ZWVTjPQSdhwRgl204Hc51YCsritMIzn8B", 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			uctx := domain.UploadContext{Repository: "github.com/acme/lint-" + c.name, Branch: "main"}
			if run := h.send("default", c.name, []byte(c.found), uctx); run.Stats.Created != c.created || run.ScannerFamily != c.name {
				t.Fatalf("run %+v", run)
			}
			if n := h.count(`SELECT count(*) FROM finding f WHERE tenant_id = $1 AND f.rule_scanner_family = '`+c.name+`' AND (f::text LIKE '%`+c.secret+`%'
				OR EXISTS (SELECT 1 FROM occurrence o WHERE o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o::text LIKE '%`+c.secret+`%'))`, h.tenant); n != 0 {
				t.Errorf("the secret is stored on %d findings", n)
			}
			if run := h.send("default", c.name, []byte(c.unchecked), uctx); run.Stats.Closed != 0 || run.Status != domain.RunCompletedWithErrors {
				t.Errorf("a file that was not checked: %+v", run)
			}
			if run := h.send("default", c.name, []byte(c.found), uctx); run.Stats.Created != 0 || run.Stats.Closed != 0 {
				t.Errorf("the same report again: %+v", run)
			}
			if run := h.send("default", c.name, []byte(c.clean), uctx); run.Stats.Closed != c.created {
				t.Errorf("the clean report: %+v", run)
			}
		})
	}
}

// SonarQube end to end, with the real module (D260). The report has the two searches the README of the parsers asks for, in the
// shape of SonarQube Cloud. A search that reached the limit of 10000 results, or lacks a page, must close nothing.
func TestSonarQube_EndToEnd_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	b, err := os.ReadFile(filepath.Join("..", "testdata", "reports", "sonarqube", "two-searches-cloud.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := string(b)
	const (
		hotspot = `{"paging":{"pageIndex":1,"pageSize":500,"total":1},"hotspots":[{"key":"h1","component":"acme_shop:src/a.js","project":"acme_shop","securityCategory":"weak-cryptography",
			"vulnerabilityProbability":"HIGH","status":"TO_REVIEW","line":3,"message":"Make sure that this generator is safe here.","ruleKey":"javascript:S2245"}],"components":[]}`
		noIssues   = `{"total":0,"p":1,"ps":500,"paging":{"pageIndex":1,"pageSize":500,"total":0},"effortTotal":0,"issues":[],"components":[],"rules":[]}`
		noHotspots = `{"paging":{"pageIndex":1,"pageSize":500,"total":0},"hotspots":[],"components":[]}`
	)
	uctx := domain.UploadContext{Repository: "github.com/acme/sonar", Branch: "main"}
	send := func(report string) domain.IngestRun { return h.send("default", "sonarqube", []byte(report), uctx) }

	if run := send(found + hotspot); run.Stats.Created != 7 || run.Status != domain.RunCompleted {
		t.Fatalf("the first report: %+v", run)
	}
	if n := h.count(`SELECT count(*) FROM finding WHERE tenant_id = $1 AND rule_scanner_family = 'sonarqube'`, h.tenant); n != 6 {
		t.Errorf("%d issues are stored, want 6: the searches overlap", n)
	}
	limit := func(records int) string { // the answer of a search with more results than SonarQube gives
		var s strings.Builder
		s.WriteString(`{"total":10000,"p":1,"ps":500,"paging":{"pageIndex":1,"pageSize":500,"total":10000},"effortTotal":1,"issues":[`)
		for i := range records {
			if i > 0 {
				s.WriteByte(',')
			}
			fmt.Fprintf(&s, `{"key":"s%d","rule":"java:S1128","component":"acme_shop:a.java","project":"acme_shop","message":"m","type":"CODE_SMELL","issueStatus":"OPEN"}`, i)
		}
		return s.String() + `]}`
	}
	for name, report := range map[string]string{"at the limit": limit(10000), "a page is missing": found[:strings.Index(found, "\n")]} {
		if run := send(report); run.Stats.Closed != 0 || run.Status != domain.RunCompletedWithErrors {
			t.Errorf("%s: %+v", name, run)
		}
	}
	if run := send(found + hotspot); run.Stats.Created != 0 || run.Stats.Closed != 0 {
		t.Errorf("the same report again: %+v", run)
	}
	if run := send(noIssues); run.Stats.Closed != 6 {
		t.Errorf("no issues any more, and nothing about hotspots: %+v", run)
	}
	if run := send(noHotspots); run.Stats.Closed != 1 {
		t.Errorf("no hotspots any more: %+v", run)
	}
}
