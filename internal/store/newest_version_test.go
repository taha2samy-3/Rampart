package store_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/store"
)

// D263, end to end over HTTP: a finding of a package says the newest version its registry has, in the list, on its own
// page, in the answer of a change, and on the page of the vulnerability; and the packages of open findings are asked about.
func TestNewestVersionOnFindings(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(
		semgrepResult("rule.lodash", "a.js", 1), semgrepResult("rule.lodash2", "b.js", 1), semgrepResult("rule.glibc", "c", 1),
		semgrepResult("rule.fixed", "d", 1), semgrepResult("rule.code", "e.go", 1),
	), domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	pkg := func(rule, base, name, installed, fixed string) uuid.UUID {
		t.Helper()
		f := findingByRule(t, h, rule)
		loc, _ := json.Marshal(domain.Location{Package: &domain.PackageLocation{Purl: base + "@" + installed, PurlBase: base, ComponentName: name, InstalledVersion: installed, FixedVersion: fixed}})
		if _, err := h.pool.Exec(ctx, `UPDATE finding SET location = $2, vulnerability_id = 'CVE-2026-1000' WHERE id = $1`, f.ID, loc); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	lodash := pkg("rule.lodash", "pkg:npm/lodash", "lodash", "4.17.20", "4.17.21")
	pkg("rule.lodash2", "pkg:npm/lodash", "lodash", "4.17.20", "4.17.21")
	pkg("rule.glibc", "pkg:deb/debian/glibc", "glibc", "2.36", "")
	fixed := pkg("rule.fixed", "pkg:npm/minimist", "minimist", "1.2.5", "1.2.6")
	if _, err := h.pool.Exec(ctx, `UPDATE finding SET state = 'fixed' WHERE id = $1`, fixed); err != nil {
		t.Fatal(err)
	}

	// No SBOM names them: the packages of open findings are asked about, a closed one's is not.
	now := time.Now().UTC()
	stale, err := h.sys.StalePackages(ctx, h.tenant, []string{"npm"}, now, 10)
	if err != nil || !slices.Equal(stale, []string{"pkg:npm/lodash"}) {
		t.Fatalf("packages to ask about: %v %v", stale, err)
	}
	pub := now.Add(-48 * time.Hour)
	if err := h.sys.SavePackageLatest(ctx, h.tenant, store.PackageLatest{PurlBase: "pkg:npm/lodash", Ecosystem: "npm", LatestVersion: "5.0.1",
		PublishedAt: &pub, Registry: "cluster/npm", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if stale, err = h.sys.StalePackages(ctx, h.tenant, []string{"npm"}, now, 10); err != nil || len(stale) != 0 {
		t.Fatalf("asked again while the answer is fresh: %v %v", stale, err)
	}

	check := func(what string, p *query.PackageVersions) {
		t.Helper()
		if p == nil || p.LatestVersion != "5.0.1" || p.Outdated != "major" || p.Ecosystem != "npm" || p.LatestRegistry != "cluster/npm" || p.LatestPublishedAt == nil {
			t.Fatalf("%s: %+v", what, p)
		}
	}
	byRule := map[string]*query.PackageVersions{}
	for _, x := range h.page("", "") {
		byRule[x.Finding.RuleID] = x.Package
	}
	check("the list", byRule["rule.lodash"])
	if g := byRule["rule.glibc"]; g == nil || g.Ecosystem != "" || g.LatestVersion != "" {
		t.Fatalf("a distribution's package has no registry: %+v", g)
	}
	if byRule["rule.code"] != nil {
		t.Fatalf("a finding in code has no package: %+v", byRule["rule.code"])
	}
	token := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	var one query.FindingResponse
	code, raw := h.callAs(token, "GET", "/api/v1/findings/"+lodash.String(), nil, nil)
	_ = json.Unmarshal(raw, &one)
	if code != http.StatusOK {
		t.Fatalf("GET: %d %s", code, raw)
	}
	check("its own page", one.Package)
	one = query.FindingResponse{}
	code, raw = h.callAs(token, "PATCH", "/api/v1/findings/"+lodash.String(), map[string]any{"note": "seen"}, nil)
	_ = json.Unmarshal(raw, &one)
	if code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", code, raw)
	}
	check("the answer of a change", one.Package)

	var impact query.VulnerabilityImpact
	code, raw = h.callAs(token, "GET", "/api/v1/vulnerabilities/CVE-2026-1000/impact", nil, nil)
	_ = json.Unmarshal(raw, &impact)
	if code != http.StatusOK || len(impact.Packages) != 2 {
		t.Fatalf("impact: %d %s", code, raw)
	}
	if p := impact.Packages[0]; p.Name != "lodash" || p.Open != 2 || p.InstalledVersion != "4.17.20" || p.FixedVersion != "4.17.21" {
		t.Fatalf("the two findings of one version are one row: %+v", p)
	}
	check("the vulnerability", &impact.Packages[0].PackageVersions)

	// fix:true read a column that nothing wrote, so it never matched.
	for q, n := range map[string]int{"fix:true": 3, "fix:false": 2, "fix:true state:open": 2} {
		if got := h.page(q, ""); len(got) != n {
			t.Errorf("%s: %d findings, want %d", q, len(got), n)
		}
	}
	if m, err := h.store.PackagesLatest(ctx, uuid.New(), []string{"pkg:npm/lodash"}); err != nil || len(m) != 0 {
		t.Fatalf("another tenant read it: %v %v", m, err)
	}
	if m, err := h.store.PackagesLatest(ctx, h.tenant, nil); err != nil || len(m) != 0 {
		t.Fatalf("no packages: %v %v", m, err)
	}
}
