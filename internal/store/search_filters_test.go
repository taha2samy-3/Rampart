package store_test

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
	"rampart/internal/query/grammar"
)

// TestSearchFilters_OnPostgreSQL runs the finding search's cve:, path: and rule: filters on PostgreSQL (D197):
// ids without case and through aliases, typed values that are never patterns, paths read from the location, and the
// indexes of migration 00081 used for the shapes the builder writes.
func TestSearchFilters_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	appStore, sysStore := setupStores(t, ctx)
	pool := sysStore.Pool()

	now := time.Now().UTC()
	tenant := &domain.Tenant{ID: uuid.New(), Slug: "search-" + uuid.NewString()[:8], DisplayName: "search", CreatedAt: now}
	if err := sysStore.CreateTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	other := &domain.Tenant{ID: uuid.New(), Slug: "search-o-" + uuid.NewString()[:8], DisplayName: "other", CreatedAt: now}
	if err := sysStore.CreateTenant(ctx, other); err != nil {
		t.Fatal(err)
	}

	// Ids unique to this run, so rows of other tests never match.
	run := strings.ToUpper(uuid.NewString()[:6])
	ghsa := "GHSA-" + strings.ToLower(run) + "-abcd-efgh" // GHSA ids are mixed case
	cveAlias := "CVE-2099-" + run + "1"
	cvePlain := "CVE-2099-" + run + "2"
	for _, id := range []string{ghsa, cvePlain} {
		if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id) VALUES ($1) ON CONFLICT DO NOTHING`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_alias (alias, vulnerability_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, cveAlias, ghsa); err != nil {
		t.Fatal(err)
	}

	type seeded struct {
		key, rule string
		vuln      *string
		loc       domain.Location
	}
	str := func(s string) *string { return &s }
	rows := []seeded{
		{key: "ghsa", rule: "rules.a", vuln: str(ghsa)},
		{key: "plain", rule: "rules.b", vuln: str(cvePlain)},
		{key: "under", rule: "rules.my_rule", loc: domain.Location{Code: &domain.CodeLocation{FilePath: "src/my_file.go"}}},
		{key: "x", rule: "rules.myXrule", loc: domain.Location{Code: &domain.CodeLocation{FilePath: "src/myXfile.go"}}},
		{key: "manifest", rule: "rules.c", loc: domain.Location{Package: &domain.PackageLocation{ManifestPath: "web/package-lock.json"}}},
		{key: "pct", rule: "rules.d", loc: domain.Location{Code: &domain.CodeLocation{FilePath: "docs/100%/a.md"}}},
	}
	seed := func(tn uuid.UUID, keys map[uuid.UUID]string) {
		app := &domain.Application{ID: uuid.New(), TenantID: tn, Slug: "s-" + uuid.NewString()[:6], Name: "S", BusinessCriticality: "high", Lifecycle: "production", CreatedAt: now}
		if err := appStore.CreateApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
		asset := &domain.Asset{ID: uuid.New(), TenantID: tn, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/" + app.Slug, DisplayName: "s", Active: true, FirstSeen: now, LastSeen: now}
		if err := appStore.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		var batch []*domain.Finding
		for _, r := range rows {
			f := &domain.Finding{
				ID: uuid.New(), TenantID: tn, FindingKey: r.key, DedupScope: app.Slug + ":main",
				AssetID: asset.ID, ApplicationID: app.ID, Track: "main", RuleScannerFamily: "semgrep", RuleID: r.rule,
				Title: r.key, Category: domain.CategorySAST, Severity: domain.SeverityHigh, ToolSeverity: "high",
				VulnerabilityID: r.vuln, Location: r.loc, State: domain.StateOpen, FirstSeen: now, LastSeen: now,
				OccurrenceCount: 1, Version: 1, CreatedAt: now, UpdatedAt: now,
			}
			if keys != nil {
				keys[f.ID] = r.key
			}
			batch = append(batch, f)
		}
		if err := appStore.UpsertFindings(ctx, tn, batch); err != nil {
			t.Fatal(err)
		}
	}
	seed(other.ID, nil) // the same rows in another tenant must never come back
	seed(tenant.ID, map[uuid.UUID]string{})

	search := func(q string) []string {
		t.Helper()
		parsed, err := grammar.Parse(q)
		if err != nil {
			t.Fatalf("parse %q: %v", q, err)
		}
		got, err := appStore.QueryFindings(ctx, tenant.ID, &parsed, "-score", 50, nil)
		if err != nil {
			t.Fatalf("query %q: %v", q, err)
		}
		var keys []string
		for _, f := range got {
			if f.TenantID != tenant.ID {
				t.Fatalf("%q returned a finding of another tenant", q)
			}
			keys = append(keys, f.FindingKey)
		}
		sort.Strings(keys)
		return keys
	}
	cases := []struct {
		q    string
		want string
	}{
		{"cve:" + ghsa, "ghsa"},
		{"cve:" + strings.ToUpper(ghsa), "ghsa"},     // without case
		{"cve:" + strings.ToLower(cveAlias), "ghsa"}, // through the alias, without case
		{"cve:" + strings.ToLower(cvePlain), "plain"},
		{"cve:CVE-2099-" + run + "*", "ghsa,plain"}, // a prefix reaches the alias too
		{"cve:CVE-2099-" + run + "_", ""},           // _ is a character of the id, not a wildcard
		{"cve:CVE-2099-%", ""},                      // % too
		{"path:src/my_file.go", "under"},            // read from location.code.file_path; _ is literal
		{"path:src/my*", "under,x"},
		{"path:web/package-lock.json", "manifest"}, // a package finding's manifest
		{"path:docs/100%/a.md", "pct"},
		{"path:docs/1*", "pct"},
		{"rule:rules.my_rule", "under"},
		{"rule:rules.my_*", "under"}, // the prefix's _ is literal: rules.myXrule is not matched
	}
	for _, c := range cases {
		if got := strings.Join(search(c.q), ","); got != c.want {
			t.Errorf("%s: got [%s], want [%s]", c.q, got, c.want)
		}
	}

	// On a handful of rows every index costs the same and the planner may take any of them; on a few thousand that it
	// has counted it takes the one that serves the expression.
	if _, err := pool.Exec(ctx, `INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id,
			title, location, tool_severity, severity, content_hash, vulnerability_id)
		SELECT gen_random_uuid(), tenant_id, 'pad-' || g, asset_id, application_id, category, rule_scanner_family, 'pad.' || g, title, location,
			tool_severity, severity, 'pad-' || g, vulnerability_id
		FROM finding, generate_series(1, 3000) g WHERE tenant_id = $1 AND finding_key = 'plain'`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	ownerURL, _ := getTestPostgresURLs(t)
	owner, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(ctx) }()
	if _, err := owner.Exec(ctx, `ANALYZE finding`); err != nil {
		t.Fatal(err)
	}

	// The shapes the builder writes are served by the indexes of migration 00081 (seq scans off, so the plan shows
	// whether an index can serve the expression at all).
	plan := func(sql string, args ...any) string {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
			t.Fatal(err)
		}
		rs, err := tx.Query(ctx, "EXPLAIN "+sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		var b strings.Builder
		for rs.Next() {
			var line string
			if err := rs.Scan(&line); err != nil {
				t.Fatal(err)
			}
			b.WriteString(line + "\n")
		}
		return b.String()
	}
	for _, c := range []struct{ index, sql string }{
		{"idx_finding_tenant_vuln_upper", `SELECT id FROM finding WHERE tenant_id = $1 AND upper(vulnerability_id) = $2`},
		{"idx_finding_tenant_vuln_upper", `SELECT id FROM finding WHERE tenant_id = $1 AND upper(vulnerability_id) LIKE 'CVE-2098-%'`},
		{"idx_finding_tenant_rule", `SELECT id FROM finding WHERE tenant_id = $1 AND rule_id = $2`},
	} {
		var p string
		if strings.Contains(c.sql, "$2") {
			p = plan(c.sql, tenant.ID, "X")
		} else {
			p = plan(c.sql, tenant.ID)
		}
		if !strings.Contains(p, c.index) {
			t.Errorf("%s does not use %s:\n%s", c.sql, c.index, p)
		}
	}
	for _, c := range []struct{ index, sql string }{
		{"idx_vulnerability_alias_upper", `SELECT vulnerability_id FROM vulnerability_alias WHERE upper(alias) = $1`},
		{"idx_vulnerability_alias_vuln_upper", `SELECT alias FROM vulnerability_alias WHERE upper(vulnerability_id) = $1`},
	} {
		if p := plan(c.sql, "X"); !strings.Contains(p, c.index) {
			t.Errorf("%s does not use %s:\n%s", c.sql, c.index, p)
		}
	}
}
