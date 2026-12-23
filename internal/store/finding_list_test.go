package store_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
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
)

// The finding list on PostgreSQL (D219): pages neither repeat nor skip a row in any order, the total stops at its limit and says so,
// and a page starts at its place in the index.
func TestFindingListPagesAndTotal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	appStore, sysStore := setupStores(t, ctx)
	now := time.Now().UTC()
	tenant := &domain.Tenant{ID: uuid.New(), Slug: "list-" + uuid.NewString()[:8], DisplayName: "list", CreatedAt: now}
	if err := sysStore.CreateTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	app := &domain.Application{ID: uuid.New(), TenantID: tenant.ID, Slug: "list", Name: "List", BusinessCriticality: "high", Lifecycle: "production", CreatedAt: now}
	if err := appStore.CreateApplication(ctx, app); err != nil {
		t.Fatal(err)
	}
	asset := &domain.Asset{ID: uuid.New(), TenantID: tenant.ID, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/list-" + tenant.Slug, DisplayName: "l", Active: true, FirstSeen: now, LastSeen: now}
	if err := appStore.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	// Few distinct values in each sort column, so most pages end among equal rows.
	seed := func(rule string, from, to int) {
		t.Helper()
		if _, err := sysStore.Pool().Exec(ctx, `
			INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id, title, location,
				tool_severity, severity, content_hash, risk_score, first_seen, last_seen)
			SELECT gen_random_uuid(), $1, $4 || g, $2, $3, 'sast', 'list', $4, 'n' || g, '{}'::jsonb,
				s, s, md5(g::text), (g % 4) * 100, now() - (g % 3) * interval '1 day', now() - (g % 5) * interval '1 hour'
			  FROM (SELECT g, (ARRAY['critical','high','medium','low','info'])[1 + g % 5] AS s FROM generate_series($5::int, $6::int) g) rows`,
			tenant.ID, asset.ID, app.ID, rule, from, to); err != nil {
			t.Fatal(err)
		}
	}
	seed("few", 1, 101)

	authn := auth.NewAuthenticatorWithStore(appStore)
	api := query.NewAPIWithAuth(appStore, enrich.NewFeedStore(), authn)
	api.SetCursorKey([]byte("list-cursor-key-list-cursor-key!"))
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	token := authn.DefaultAdminToken(tenant.ID)
	type page struct {
		Items []struct {
			Finding struct {
				ID uuid.UUID `json:"id"`
			} `json:"finding"`
		} `json:"items"`
		Total      int    `json:"total"`
		TotalMore  bool   `json:"total_more"`
		NextCursor string `json:"next_cursor"`
	}
	list := func(params url.Values) page {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/findings?"+params.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var p page
		if err := json.NewDecoder(res.Body).Decode(&p); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%v: status %d, %v", params, res.StatusCode, err)
		}
		return p
	}

	rank := `CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`
	for sort, order := range map[string]string{
		"-score": "risk_score DESC, id DESC", "score": "risk_score, id", "-seen": "last_seen DESC, id DESC", "seen": "last_seen, id",
		"-age": "first_seen DESC, id DESC", "age": "first_seen, id", "severity": rank + " DESC, id DESC",
	} {
		rows, err := sysStore.Pool().Query(ctx, `SELECT id FROM finding WHERE tenant_id = $1 AND rule_id = 'few' ORDER BY `+order, tenant.ID)
		if err != nil {
			t.Fatal(err)
		}
		want, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			t.Fatal(err)
		}
		var got []uuid.UUID
		params := url.Values{"q": {"rule:few"}, "sort": {sort}, "limit": {"7"}}
		for range 50 {
			p := list(params)
			if p.Total != 101 || p.TotalMore {
				t.Fatalf("%s: total %d, more %v; want 101 exactly", sort, p.Total, p.TotalMore)
			}
			for _, it := range p.Items {
				got = append(got, it.Finding.ID)
			}
			if p.NextCursor == "" {
				break
			}
			params.Set("cursor", p.NextCursor)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the pages give %d rows that are not the %d of the whole list in its order", sort, len(got), len(want))
		}
	}

	// The total is exact up to the limit, and "at least" from one more.
	seed("many", 1, sqlbuilder.CountLimit)
	if p := list(url.Values{"q": {"rule:many"}}); p.Total != sqlbuilder.CountLimit || p.TotalMore {
		t.Errorf("at the limit: total %d, more %v; want it exact", p.Total, p.TotalMore)
	}
	seed("many", sqlbuilder.CountLimit+1, sqlbuilder.CountLimit+5)
	if p := list(url.Values{"q": {"rule:many"}, "limit": {"1"}}); p.Total != sqlbuilder.CountLimit || !p.TotalMore || p.NextCursor == "" {
		t.Errorf("over the limit: total %d, more %v, cursor %q; want the limit, more, and a next page", p.Total, p.TotalMore, p.NextCursor)
	}

	// app: takes a slug as typed or a name without case, and only the tenant's own applications (D219).
	other := &domain.Tenant{ID: uuid.New(), Slug: "list-" + uuid.NewString()[:8], DisplayName: "other", CreatedAt: now}
	if err := sysStore.CreateTenant(ctx, other); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*domain.Application{
		{ID: uuid.New(), TenantID: tenant.ID, Slug: "one", Name: "Twin", CreatedAt: now}, {ID: uuid.New(), TenantID: tenant.ID, Slug: "two", Name: "twin", CreatedAt: now},
		{ID: uuid.New(), TenantID: tenant.ID, Slug: "a_b", Name: "A_B", CreatedAt: now}, {ID: uuid.New(), TenantID: tenant.ID, Slug: "axb", Name: "AxB", CreatedAt: now},
		{ID: uuid.New(), TenantID: other.ID, Slug: "theirs", Name: "Theirs", CreatedAt: now},
	} {
		if err := appStore.CreateApplication(ctx, a); err != nil {
			t.Fatal(err)
		}
		if a.TenantID != tenant.ID {
			continue
		}
		if _, err := sysStore.Pool().Exec(ctx, `
			INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id, title, location,
				tool_severity, severity, content_hash)
			VALUES (gen_random_uuid(), $1, 'app-' || $4::text, $2, $3, 'sast', 'list', 'apps', $4, '{}'::jsonb, 'low', 'low', $4)`, tenant.ID, asset.ID, a.ID, a.Slug); err != nil {
			t.Fatal(err)
		}
	}
	seedID := app.ID.String()
	for q, want := range map[string]int{
		"app:one": 1, "app:ONE": 0, "app:twin": 2, "app:TWIN": 2, "app:one,two": 2, "app:one,twin": 2, "app:a_b": 1, "app:theirs": 0, "app:nothing": 0,
		"rule:apps -app:one": 3, "rule:apps -app:twin": 2, "rule:apps -app:nothing": 4, "rule:few app:LIST": 101, "rule:few app:one," + seedID: 101, "app:nothing,one": 1,
	} {
		p := list(url.Values{"q": {q}})
		if p.Total != want || len(p.Items) != min(want, 50) {
			t.Errorf("%s: total %d with %d rows, want %d", q, p.Total, len(p.Items), want)
		}
	}

	// The next page starts at its place: its position is a condition of the index, not a filter on what was read.
	// Only the owner may ANALYZE; for another role it is a warning and nothing happens, and the planner takes the table for a few rows.
	ownerURL, _ := getTestPostgresURLs(t)
	owner, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(ctx)) }()
	if _, err := owner.Exec(ctx, `ANALYZE finding`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ q, sort, val, column string }{
		{"", "-score", "100", "risk_score"},
		{"rule:many", "-score", "100", "risk_score"},
		{"", "age", now.Add(-24 * time.Hour).Format(time.RFC3339Nano), "first_seen"},
	} {
		parsed, err := grammar.Parse(tc.q)
		if err != nil {
			t.Fatal(err)
		}
		sql, args, err := sqlbuilder.BuildFindingQuery(tenant.ID, "id", &parsed, tc.sort, 50, &sqlbuilder.Cursor{SortKey: tc.sort, SortVal: tc.val, ID: uuid.NewString()})
		if err != nil {
			t.Fatal(err)
		}
		p := planAsServer(t, ctx, appStore.Pool(), tenant.ID, sql, args...)
		if !regexp.MustCompile(`Index Cond: .*ROW\(` + tc.column + `, id\)`).MatchString(p) {
			t.Errorf("q=%q sort=%s: the page does not start at its place in an index:\n%s", tc.q, tc.sort, p)
		}
		if regexp.MustCompile(`\bSort\b *\(`).MatchString(p) {
			t.Errorf("q=%q sort=%s: the page is sorted out of every match:\n%s", tc.q, tc.sort, p)
		}
	}
}
