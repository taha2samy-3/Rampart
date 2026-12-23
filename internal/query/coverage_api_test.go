package query_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

type coverageStore struct {
	*ingest.MemoryStore
	rows  []store.ApplicationCoverageRow
	scans []store.ScanEvidence
	since time.Time
}

func (c *coverageStore) ListCoverageApplications(context.Context, uuid.UUID) ([]store.ApplicationCoverageRow, error) {
	return c.rows, nil
}

func (c *coverageStore) RecentScans(_ context.Context, _ uuid.UUID, _ []uuid.UUID, since time.Time) ([]store.ScanEvidence, error) {
	c.since = since
	var out []store.ScanEvidence
	for _, s := range c.scans {
		if !s.At.Before(since) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (c *coverageStore) FamilyFindingCategories(context.Context, uuid.UUID) (map[string][]string, error) {
	return map[string][]string{"acme-scanner": {"secrets"}}, nil
}

func TestTenantCoverageEndpoint(t *testing.T) {
	tenantID := domain.NewID()
	appID := domain.NewID()
	st := &coverageStore{
		MemoryStore: ingest.NewMemoryStore(),
		rows: []store.ApplicationCoverageRow{
			{
				ApplicationID: appID,
				Slug:          "payments",
				Name:          "Payments API",
				Team:          "platform-sec",
				OnCall:        "#payments-oncall",
				Labels:        map[string]string{"tier": "1"},
				// What the store says about categories is not trusted: the API computes them from the scans.
				CoveredCategories: []string{"container"},
			},
		},
		scans: []store.ScanEvidence{
			{App: appID, Family: "semgrep", At: time.Now().Add(-2 * 24 * time.Hour)},   // sast, secret
			{App: appID, Family: "grype", At: time.Now().Add(-30 * 24 * time.Hour)},    // outside 14 days
			{App: domain.NewID(), Family: "trivy", At: time.Now().Add(-1 * time.Hour)}, // another application
		},
	}
	authn := auth.NewAuthenticatorWithStore(st)
	tok := auth.FormatToken(tenantID, "viewer_tok_coverage")
	authn.RegisterToken(tok, &auth.TokenRecord{
		ID: domain.NewID(), TenantID: tenantID, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC(),
	})

	api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/coverage?days=14", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var got struct {
		WindowDays int                            `json:"window_days"`
		Items      []store.ApplicationCoverageRow `json:"items"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.WindowDays != 14 {
		t.Errorf("window_days = %d, want 14", got.WindowDays)
	}
	if len(got.Items) != 1 || got.Items[0].Team != "platform-sec" || got.Items[0].OnCall != "#payments-oncall" {
		t.Fatalf("unexpected coverage items: %+v", got.Items)
	}
	if it := got.Items[0]; !slices.Equal(it.CoveredCategories, []string{"sast", "secret"}) || !slices.Equal(it.MissingCategories, []string{"container", "sca"}) {
		t.Fatalf("categories: covered %v missing %v", it.CoveredCategories, it.MissingCategories)
	}
	if d := time.Since(st.since); d < 14*24*time.Hour-time.Minute || d > 14*24*time.Hour+time.Minute {
		t.Fatalf("the window asked of the store: %v", d)
	}

	call := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, bad := range []string{"0", "-3", "366", "abc", "7.5", "1e2"} {
		if code := call("/api/v1/coverage?days=" + bad); code != http.StatusBadRequest {
			t.Errorf("days=%s: %d, want 400", bad, code)
		}
	}
	for _, good := range []string{"1", "365"} {
		if code := call("/api/v1/coverage?days=" + good); code != http.StatusOK {
			t.Errorf("days=%s: %d, want 200", good, code)
		}
	}
}

// A store that cannot read coverage answers 501, never an empty list that reads as "all covered".
func TestTenantCoverageNeedsAStoreThatReadsIt(t *testing.T) {
	mem := ingest.NewMemoryStore()
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	authn := auth.NewAuthenticatorWithStore(mem)
	api := query.NewAPIWithAuth(mem, enrich.NewFeedStore(), authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/coverage", nil)
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenantID))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status %d, want 501: %s", rec.Code, rec.Body.String())
	}
}
