package query_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// licenceStore is the in-memory store with licence groups and an inventory of components.
type licenceStore struct {
	*ingest.MemoryStore
	cfg     *apply.MemoryConfigStore
	comps   []store.InventoryComponent
	listErr error
}

func (s *licenceStore) ListLicenseGroups(ctx context.Context, tenantID uuid.UUID) ([]domain.StoredLicenseGroup, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.cfg.ListLicenseGroups(ctx, tenantID)
}
func (s *licenceStore) ListInventoryAssets(context.Context, uuid.UUID, int) ([]store.InventoryAsset, error) {
	return nil, nil
}
func (s *licenceStore) ListInventoryComponents(context.Context, uuid.UUID, store.ComponentQuery) ([]store.InventoryComponent, int, error) {
	out := make([]store.InventoryComponent, len(s.comps))
	copy(out, s.comps)
	return out, len(out), nil
}

func newLicenceRig(t *testing.T) (*analyzerRig, *licenceStore) {
	t.Helper()
	mem := ingest.NewMemoryStore()
	ls := &licenceStore{MemoryStore: mem, cfg: apply.NewMemoryConfigStore()}
	authn := auth.NewAuthenticatorWithStore(mem)
	tenant := domain.NewID()
	r := &analyzerRig{t: t, st: mem, tenant: tenant}
	r.viewer = auth.FormatToken(tenant, "viewer_token_for_licence_api")
	authn.RegisterToken(r.viewer, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	r.api = query.NewAPIWithAuth(ls, enrich.NewFeedStore(), authn)
	r.mux = http.NewServeMux()
	r.api.RegisterRoutes(r.mux)
	return r, ls
}

func TestLicenseGroupsAPI(t *testing.T) {
	ctx := context.Background()
	r, ls := newLicenceRig(t)

	// None installed: an empty list, never invented defaults.
	code, body := r.call(r.viewer, http.MethodGet, "/api/v1/license-groups", "")
	if code != http.StatusOK || body["total"].(float64) != 0 || body["spdx_list_version"] == "" {
		t.Fatalf("empty list: %d %v", code, body)
	}

	_ = ls.cfg.SaveClusterPolicy(ctx, domain.LicenseGroupKind, apply.PolicyObject{Name: "strong-copyleft",
		Spec: []byte(`{"description":"Whole-work copyleft","basis":"Ours","licenses":["gpl-3.0-only","GPL-2.0-only"]}`)})
	tn := r.tenant
	_ = ls.cfg.SaveTenantPolicy(ctx, tn, domain.LicenseGroupKind, apply.PolicyObject{Namespace: "acme-ns", Name: "permissive",
		Spec: []byte(`{"licenses":["MIT","Apache-2.0"]}`)})
	_ = ls.cfg.SaveClusterPolicy(ctx, domain.LicenseGroupKind, apply.PolicyObject{Name: "typo",
		Spec: []byte(`{"licenses":["GPLv3"]}`), Error: "not SPDX licence ids: GPLv3"})
	// another tenant's group is not seen
	_ = ls.cfg.SaveTenantPolicy(ctx, domain.NewID(), domain.LicenseGroupKind, apply.PolicyObject{Namespace: "other-ns", Name: "secret",
		Spec: []byte(`{"licenses":["MIT"]}`)})

	code, body = r.call(r.viewer, http.MethodGet, "/api/v1/license-groups", "")
	if code != http.StatusOK || body["total"].(float64) != 3 {
		t.Fatalf("list: %d %v", code, body)
	}
	byKey := map[string]map[string]any{}
	for _, it := range body["items"].([]any) {
		m := it.(map[string]any)
		byKey[m["key"].(string)] = m
	}
	sc := byKey["strong-copyleft"]
	if sc == nil || sc["scope"] != "cluster" || sc["state"] != "ready" || sc["basis"] != "Ours" || sc["description"] != "Whole-work copyleft" {
		t.Fatalf("cluster group: %v", sc)
	}
	if ids := sc["licenses"].([]any); len(ids) != 2 || ids[0] != "GPL-3.0-only" {
		t.Errorf("ids should be in the list's case: %v", ids)
	}
	if p := byKey["acme-ns/permissive"]; p == nil || p["scope"] != "tenant" || p["namespace"] != "acme-ns" {
		t.Errorf("tenant group keyed namespace/name: %v", p)
	}
	if ty := byKey["typo"]; ty == nil || ty["state"] != "refused" || ty["reason"] == "" {
		t.Errorf("a refused group says so with its reason: %v", ty)
	}

	// No credentials: 401.
	rec := httptest.NewRecorder()
	r.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/license-groups", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no credentials: want 401, got %d", rec.Code)
	}
}

func TestInventoryComponentsCarryLicenceGroups(t *testing.T) {
	ctx := context.Background()
	r, ls := newLicenceRig(t)
	_ = ls.cfg.SaveClusterPolicy(ctx, domain.LicenseGroupKind, apply.PolicyObject{Name: "strong-copyleft",
		Spec: []byte(`{"licenses":["GPL-3.0-only"]}`)})
	_ = ls.cfg.SaveTenantPolicy(ctx, r.tenant, domain.LicenseGroupKind, apply.PolicyObject{Namespace: "acme-ns", Name: "permissive",
		Spec: []byte(`{"licenses":["MIT","Apache-2.0"]}`)})
	ls.comps = []store.InventoryComponent{
		{Name: "dual", Licenses: []string{"MIT OR GPL-3.0-only"}},
		{Name: "both", Licenses: []string{"MIT", "GPL-3.0-only"}},
		{Name: "pom", Licenses: []string{"The Apache Software License, Version 2.0"}},
		{Name: "odd", Licenses: []string{"Custom EULA"}},
		{Name: "none"},
	}

	code, body := r.call(r.viewer, http.MethodGet, "/api/v1/inventory/components", "")
	if code != http.StatusOK {
		t.Fatalf("components: %d %v", code, body)
	}
	rows := map[string]map[string]any{}
	for _, c := range body["components"].([]any) {
		m := c.(map[string]any)
		rows[m["name"].(string)] = m
	}
	strs := func(v any) []string {
		var out []string
		for _, x := range v.([]any) {
			out = append(out, x.(string))
		}
		return out
	}
	if g := strs(rows["dual"]["license_groups"]); len(g) != 0 {
		t.Errorf("MIT OR GPL-3.0-only can be used under MIT: in neither group (not every choice is permissive), got %v", g)
	}
	if rows["dual"]["license_expression"] != "MIT OR GPL-3.0-only" {
		t.Errorf("expression: %v", rows["dual"]["license_expression"])
	}
	if g := strs(rows["both"]["license_groups"]); len(g) != 2 {
		t.Errorf("two entries are both required: in both groups, got %v", g)
	}
	if rows["pom"]["license_expression"] != "Apache-2.0" || strs(rows["pom"]["license_groups"])[0] != "acme-ns/permissive" {
		t.Errorf("a mapped name: %v", rows["pom"])
	}
	if rows["odd"]["license_expression"] != nil || strs(rows["odd"]["licenses_not_recognised"])[0] != "Custom EULA" {
		t.Errorf("not recognised stays raw with a null expression: %v", rows["odd"])
	}
	if rows["none"]["license_expression"] != nil || len(strs(rows["none"]["license_ids"])) != 0 || rows["none"]["licenses"] == nil {
		t.Errorf("no licence: empty lists and null expression, got %v", rows["none"])
	}

	// The groups cannot be read: the request fails, rather than calling every component "in no group".
	ls.listErr = errors.New("database down")
	if code, _ := r.call(r.viewer, http.MethodGet, "/api/v1/inventory/components", ""); code != http.StatusInternalServerError {
		t.Errorf("want 500 when the licence groups cannot be read, got %d", code)
	}
}
