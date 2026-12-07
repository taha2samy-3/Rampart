package query_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// docs/54 W7, D160: a package row carries the identity its SBOM stated, and internal is computed on read from the tenant's
// internalPackages as they are now.
func TestAPI_InventoryComponentsCarryIdentityAndInternal(t *testing.T) {
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	mem := ingest.NewMemoryStore()
	if err := mem.CreateTenant(context.Background(), &domain.Tenant{ID: tenantID, Slug: "acme", InternalPackages: []string{"pkg:npm/@acme/*"}}); err != nil {
		t.Fatal(err)
	}
	is := &inventoryStore{MemoryStore: mem, comps: []store.InventoryComponent{
		{Name: "@acme/ui", Version: "1", Purl: "pkg:npm/%40acme/ui@1", Type: "npm", Supplier: "Acme Corp", CPE: "cpe:2.3:a:acme:ui:1:*:*:*:*:*:*:*",
			ComponentType: "library", ExternalRefs: []domain.ExternalRef{{Type: "vcs", URL: "https://github.com/acme/ui"}}},
		{Name: "lodash", Version: "4", Purl: "pkg:npm/lodash@4", Type: "npm"},
	}}
	authn := auth.NewAuthenticatorWithStore(mem)
	token := authn.DefaultAdminToken(tenantID)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(is, nil, authn).RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/api/v1/inventory/components", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Components []map[string]any `json:"components"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Components) != 2 {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
	ui, lodash := body.Components[0], body.Components[1]
	if ui["internal"] != true || ui["supplier"] != "Acme Corp" || ui["component_type"] != "library" || ui["cpe"] == nil || ui["external_refs"] == nil {
		t.Errorf("the internal package row: %v", ui)
	}
	if lodash["internal"] != false {
		t.Errorf("a public package is not internal: %v", lodash)
	}
	for _, k := range []string{"cpe", "supplier", "authors", "publisher", "copyright", "component_type", "external_refs"} {
		if _, ok := lodash[k]; ok {
			t.Errorf("%s is sent for a package whose SBOM did not state it: %v", k, lodash)
		}
	}
}
