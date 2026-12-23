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
	"rampart/internal/componentpolicy"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

type parityStore struct {
	*ingest.MemoryStore
	policies  map[string][]domain.StoredPolicyObject
	snapshots []store.TenantSnapshot
	days      int // the limit of the last request
}

func (s *parityStore) ListPoliciesByKind(_ context.Context, _ uuid.UUID, kind string) ([]domain.StoredPolicyObject, error) {
	return s.policies[kind], nil
}

func (s *parityStore) ListSnapshots(_ context.Context, _ uuid.UUID, _ *uuid.UUID, limit int) ([]store.TenantSnapshot, error) {
	s.days = limit
	return s.snapshots, nil
}

func TestParityAPI_RegistriesComponentPoliciesAndSnapshots(t *testing.T) {
	tenantID := domain.NewID()
	st := &parityStore{
		MemoryStore: ingest.NewMemoryStore(),
		policies: map[string][]domain.StoredPolicyObject{
			domain.PackageRegistryKind: {{Origin: "cluster", Name: "npm-public", Spec: json.RawMessage(`{"ecosystem":"npm","url":"https://registry.npmjs.org"}`)}},
			componentpolicy.Kind:       {{Origin: "cluster", Name: "no-gpl", Spec: json.RawMessage(`{"mode":"enforce","severity":"high","condition":"'strong-copyleft' in component.licenseGroups"}`)}},
		},
		snapshots: []store.TenantSnapshot{{
			ID: domain.NewID(), TenantID: tenantID, SnapshotDate: "2026-12-07", Critical: 1, High: 4, PostureScore: 810, ComponentsTotal: 25, ComponentsOutdated: 3,
		}},
	}
	authn := auth.NewAuthenticatorWithStore(st)
	tok := auth.FormatToken(tenantID, "viewer_tok_parity")
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})

	api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	for _, tc := range []struct {
		path string
	}{
		{"/api/v1/registries"},
		{"/api/v1/component-policies"},
		{"/api/v1/snapshots"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d %s", tc.path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body["configured"] != true || len(body["items"].([]any)) != 1 {
			t.Fatalf("%s: unexpected body %v", tc.path, body)
		}
	}

	// The number of days that the screen asks for is used, and one that makes no sense is refused.
	for q, want := range map[string]int{"": 90, "?limit=14": 14, "?limit=1": 1, "?limit=365": 365, "?limit=0": 0, "?limit=366": 0, "?limit=x": 0, "?limit=-5": 0} {
		st.days = 0
		req := httptest.NewRequest(http.MethodGet, "/api/v1/snapshots"+q, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		code := http.StatusOK
		if want == 0 {
			code = http.StatusBadRequest
		}
		if rec.Code != code || st.days != want {
			t.Errorf("snapshots%s: %d for %d days, want %d for %d", q, rec.Code, st.days, code, want)
		}
	}
}
