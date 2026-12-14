package query_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	rows []store.ApplicationCoverageRow
}

func (c *coverageStore) ListTenantCoverage(_ context.Context, _ uuid.UUID, _ int) ([]store.ApplicationCoverageRow, error) {
	return c.rows, nil
}

func TestTenantCoverageEndpoint(t *testing.T) {
	tenantID := domain.NewID()
	appID := domain.NewID()
	st := &coverageStore{
		MemoryStore: ingest.NewMemoryStore(),
		rows: []store.ApplicationCoverageRow{
			{
				ApplicationID:     appID,
				Slug:              "payments",
				Name:              "Payments API",
				Team:              "platform-sec",
				OnCall:            "#payments-oncall",
				Labels:            map[string]string{"tier": "1"},
				CoveredCategories: []string{"sast", "sca"},
				MissingCategories: []string{"container", "secret"},
			},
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
	if len(got.Items) != 1 || got.Items[0].Team != "platform-sec" || len(got.Items[0].MissingCategories) != 2 {
		t.Fatalf("unexpected coverage items: %+v", got.Items)
	}
}
