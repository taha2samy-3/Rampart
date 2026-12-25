//go:build perf

// The query SLO on a large dataset (docs/09 Phase 4, docs/56 C2, D180). It runs only with -tags perf, in
// .github/workflows/perf-slo.yml: seeding millions of rows does not belong in the normal test run.
//
// What it measures is what a user waits for: GET /api/v1/findings through the query API, as rampart_app with
// row-level security on, so the filter, the sort, the keyset page and the total count are the API's own SQL.
package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/query"
	"rampart/internal/query/grammar"
	"rampart/internal/query/sqlbuilder"
	"rampart/internal/store"
)

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// seedPerfTenant writes apps applications with one asset each through the store, then n findings spread over
// them in SQL on the server (generate_series): a client-side COPY of millions of rows is slower and proves nothing
// more.
func seedPerfTenant(t *testing.T, ctx context.Context, owner *pgx.Conn, appStore interface {
	CreateApplication(context.Context, *domain.Application) error
	CreateAsset(context.Context, *domain.Asset) error
}, tenant uuid.UUID, apps, n int) {
	t.Helper()
	now := time.Now().UTC()
	appIDs := make([]uuid.UUID, apps)
	assetIDs := make([]uuid.UUID, apps)
	for i := range apps {
		app := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: fmt.Sprintf("app-%03d", i), Name: fmt.Sprintf("App %03d", i),
			BusinessCriticality: "high", Lifecycle: "production", CreatedAt: now}
		if err := appStore.CreateApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
		asset := &domain.Asset{ID: uuid.New(), TenantID: tenant, ApplicationID: &app.ID, Type: domain.AssetRepository,
			Key: fmt.Sprintf("github.com/perf/app-%03d", i), DisplayName: app.Slug, Active: true, FirstSeen: now, LastSeen: now}
		if err := appStore.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		appIDs[i], assetIDs[i] = app.ID, asset.ID
	}
	const chunk = 500_000
	for from := 0; from < n; from += chunk {
		to := min(from+chunk, n) - 1
		// Spread: 5 severities, 1 in 7 fixed, 1 in 50 accepted, 500 rules, 1000 distinct scores, a CVE on SCA rows,
		// first seen over two years. The state's modulus is not the severity's: with both on 5, every critical row was
		// fixed and "open critical" matched nothing.
		_, err := owner.Exec(ctx, `
			INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id,
				title, location, tool_severity, severity, content_hash, risk_score, state, vulnerability_id, purl_base,
				first_seen, last_seen)
			SELECT gen_random_uuid(), $1, 'perf-' || g, ($2::uuid[])[1 + g % $4], ($3::uuid[])[1 + g % $4],
				CASE WHEN g % 2 = 0 THEN 'sca' ELSE 'sast' END, 'perf', 'rules.r' || (g % 500),
				'Finding number ' || g, '{}'::jsonb,
				(ARRAY['critical','high','medium','low','info'])[1 + g % 5], (ARRAY['critical','high','medium','low','info'])[1 + g % 5],
				md5(g::text), (g::bigint * 7919) % 1000,
				CASE WHEN g % 7 = 0 THEN 'fixed' WHEN g % 50 = 1 THEN 'risk_accepted' ELSE 'open' END,
				CASE WHEN g % 2 = 0 THEN 'CVE-2024-' || (10000 + g % 20000) END,
				CASE WHEN g % 2 = 0 THEN 'pkg:npm/lib-' || (g % 3000) END,
				now() - (g % 730) * interval '1 day', now() - (g % 60) * interval '1 hour'
			FROM generate_series($5::int, $6::int) AS g`,
			tenant, assetIDs, appIDs, apps, from, to)
		if err != nil {
			t.Fatalf("seed rows %d..%d: %v", from, to, err)
		}
	}
}

func TestQuerySLO(t *testing.T) {
	findings := envInt("RAMPART_PERF_FINDINGS", 5_000_000)
	noise := envInt("RAMPART_PERF_OTHER_TENANT_FINDINGS", findings/10)
	p95Limit := time.Duration(envInt("RAMPART_PERF_P95_MS", 250)) * time.Millisecond
	samples := envInt("RAMPART_PERF_SAMPLES", 25)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	appStore, sysStore := setupStores(t, ctx)
	directURL, _ := getTestPostgresURLs(t)
	owner, err := pgx.Connect(ctx, directURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(ctx) }()

	mk := func(slug string) uuid.UUID {
		tn := &domain.Tenant{ID: uuid.New(), Slug: slug + "-" + uuid.NewString()[:8], DisplayName: slug, CreatedAt: time.Now().UTC()}
		if err := sysStore.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		return tn.ID
	}
	tenant, other := mk("perf"), mk("perf-other")

	t0 := time.Now()
	seedPerfTenant(t, ctx, owner, appStore, tenant, 50, findings)
	seedPerfTenant(t, ctx, owner, appStore, other, 5, noise) // another tenant's rows: the tenant filter and RLS must skip them
	small := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: "perf-small", Name: "Small", CreatedAt: time.Now().UTC()}
	if err := appStore.CreateApplication(ctx, small); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `
		INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id, title, location, tool_severity, severity, content_hash)
		SELECT gen_random_uuid(), $1, 'small-' || g, (SELECT id FROM asset WHERE tenant_id = $1 LIMIT 1), $2, 'sast', 'perf', 'rules.small', 'Small ' || g, '{}'::jsonb, 'low', 'low', md5(g::text)
		  FROM generate_series(1, 200) AS g`, tenant, small.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `VACUUM ANALYZE finding`); err != nil {
		t.Fatal(err)
	}
	t.Logf("seeded %d findings (+%d in another tenant) in %s", findings, noise, time.Since(t0).Round(time.Second))

	authn := auth.NewAuthenticatorWithStore(appStore)
	token := authn.DefaultAdminToken(tenant)
	api := query.NewAPIWithAuth(appStore, enrich.NewFeedStore(), authn)
	api.SetCursorKey([]byte("perf-cursor-key-perf-cursor-key!"))
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	type pageResp struct {
		Items      []json.RawMessage `json:"items"`
		Total      int               `json:"total"`
		NextCursor string            `json:"next_cursor"`
	}
	get := func(params url.Values) (time.Duration, pageResp) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/findings?"+params.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		start := time.Now()
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var p pageResp
		if err := json.NewDecoder(res.Body).Decode(&p); err != nil {
			t.Fatalf("%v: decode: %v", params, err)
		}
		took := time.Since(start)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%v: status %d", params, res.StatusCode)
		}
		return took, p
	}

	// The default view is the first page; a user also pages on, so the page after a cursor is timed as well.
	cases := []struct {
		name     string
		params   url.Values
		nextPage bool
		budgeted bool // false: measured and reported, not held to the budget (see D180)
	}{
		{"default (all, -score)", url.Values{}, true, true},
		{"open, -score", url.Values{"q": {"state:open"}}, true, true},
		{"open critical", url.Values{"q": {"state:open severity:critical"}}, true, true},
		{"open critical,high, -seen", url.Values{"q": {"state:open severity:critical,high"}, "sort": {"-seen"}}, true, false}, // no index, and no screen offers it (D219)
		{"one application", url.Values{"q": {"app:app-007 state:open"}}, true, true},
		{"a small application", url.Values{"q": {"app:perf-small state:open"}}, false, true}, // 200 findings of the lowest score among all the others (D219)
		{"one rule", url.Values{"q": {"rule:rules.r42"}}, false, true},
		{"one CVE", url.Values{"q": {"cve:CVE-2024-10042"}}, false, true},
		{"score >= 900, age", url.Values{"q": {"score:>=900"}, "sort": {"age"}}, true, true},
		{"open, by severity", url.Values{"q": {"state:open"}, "sort": {"severity"}}, true, false},
		{"free text", url.Values{"q": {"number 4242"}}, false, false},
	}

	// A query over the budget is shown with its plans, so the run says why.
	explain := func(params url.Values) {
		parsed, err := grammar.Parse(params.Get("q"))
		if err != nil {
			t.Fatal(err)
		}
		tx, err := owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q, err := store.ApplicationsByID(ctx, tx, tenant, &parsed)
		_ = tx.Rollback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		page, pageArgs, err := sqlbuilder.BuildFindingQuery(tenant, "id", q, params.Get("sort"), 50, nil)
		if err != nil {
			t.Fatal(err)
		}
		count, countArgs := sqlbuilder.BuildCountQuery(tenant, q)
		t.Logf("page:\n%s", planAsServer(t, ctx, appStore.Pool(), tenant, "(ANALYZE, BUFFERS) "+page, pageArgs...))
		t.Logf("count:\n%s", planAsServer(t, ctx, appStore.Pool(), tenant, "(ANALYZE, BUFFERS) "+count, countArgs...))
	}

	failed := false
	for _, c := range cases {
		c.params.Set("limit", "50")
		_, first := get(c.params) // warm the cache: the budget is for a warm database
		if len(first.Items) == 0 {
			t.Errorf("%s: no rows; the seed does not match the filter", c.name)
			continue
		}
		var cursor string
		if c.nextPage {
			cursor = first.NextCursor
			if cursor == "" {
				t.Errorf("%s: no next page", c.name)
				continue
			}
		}
		durs := make([]time.Duration, 0, samples)
		var spent time.Duration
		for range samples {
			p := url.Values{}
			for k, v := range c.params {
				p[k] = v
			}
			if cursor != "" && len(durs)%2 == 1 { // alternate the first page and the next page
				p.Set("cursor", cursor)
			}
			d, _ := get(p)
			durs = append(durs, d)
			if spent += d; spent > 20*time.Second && len(durs) >= 5 {
				break // far over the budget: more samples say nothing new
			}
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		p50, p95 := durs[len(durs)/2], durs[(len(durs)*95+99)/100-1]
		verdict := "ok"
		switch {
		case !c.budgeted:
			verdict = "reported only"
		case p95 > p95Limit:
			verdict, failed = "OVER BUDGET", true
		}
		t.Logf("SLO %-28s total=%-8d p50=%-10s p95=%-10s budget=%s  %s", c.name, first.Total,
			p50.Round(time.Millisecond), p95.Round(time.Millisecond), p95Limit, verdict)
		if p95 > p95Limit {
			explain(c.params)
		}
	}
	// The pages that add up every open finding are measured and reported, not held to the budget of a list (D246, D247).
	for _, path := range []string{"/api/v1/dashboards/overview", "/api/v1/dashboards/charts?days=90", "/api/v1/vulnerabilities?limit=50"} {
		var durs []time.Duration
		for range 5 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			start := time.Now()
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d", path, res.StatusCode)
			}
			durs = append(durs, time.Since(start))
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		t.Logf("SLO %-40s median=%-10s slowest=%-10s reported only", path, durs[2].Round(time.Millisecond), durs[4].Round(time.Millisecond))
	}
	if failed {
		t.Fatalf("at least one query is over the p95 budget of %s", p95Limit)
	}
}
