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
)

type idpStore struct {
	*ingest.MemoryStore
	items []domain.IdentityProvider
}

func (s *idpStore) ListIdentityProviders(_ context.Context, _ *uuid.UUID) ([]domain.IdentityProvider, error) {
	return s.items, nil
}

func TestListIdentityProvidersEndpoint(t *testing.T) {
	tenantID := domain.NewID()
	st := &idpStore{
		MemoryStore: ingest.NewMemoryStore(),
		items: []domain.IdentityProvider{
			{
				ID:          domain.NewID(),
				Name:        "okta-saml",
				DisplayName: "Okta SAML",
				Type:        domain.IdPSAML,
				Spec: domain.IdentityProviderSpec{
					Type: domain.IdPSAML,
					SAML: &domain.IdPSAMLConfig{EntityID: "https://okta.example/app", MetadataURL: "https://okta.example/metadata"},
				},
			},
		},
	}
	if err := st.CreateTenant(context.Background(), &domain.Tenant{ID: tenantID, Slug: "acme"}); err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	tok := auth.FormatToken(tenantID, "admin_tok_idp")
	authn.RegisterToken(tok, &auth.TokenRecord{
		ID: domain.NewID(), TenantID: tenantID, Subject: "ada", Role: auth.RoleAdmin, CreatedAt: time.Now().UTC(),
	})

	api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/identity-providers", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Items []query.IdentityProviderSummary `json:"items"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].Type != "saml" || got.Items[0].SAMLMetadataEP != "/auth/saml/okta-saml/metadata" {
		t.Fatalf("unexpected idp response: %+v", got.Items)
	}
}
