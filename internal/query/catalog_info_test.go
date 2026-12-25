package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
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

type catalogMemory struct {
	*ingest.MemoryStore
	stored  map[uuid.UUID]*store.ApplicationCatalogEntity
	saveErr error
}

func (c *catalogMemory) SaveApplicationCatalogEntity(_ context.Context, _ uuid.UUID, app uuid.UUID, content string, e *domain.CatalogEntity, by string) error {
	if c.saveErr != nil {
		return c.saveErr
	}
	if e == nil {
		delete(c.stored, app)
		return nil
	}
	c.stored[app] = &store.ApplicationCatalogEntity{Content: content, Entity: domain.CatalogEntity{Ref: e.Ref, Owner: e.Owner, System: e.System, Lifecycle: e.Lifecycle}, UpdatedBy: by, UpdatedAt: time.Now()}
	return nil
}

func (c *catalogMemory) GetApplicationCatalogEntity(_ context.Context, _ uuid.UUID, app uuid.UUID) (*store.ApplicationCatalogEntity, error) {
	return c.stored[app], nil
}

func catalogServer(t *testing.T, team string, withStore bool) (*http.ServeMux, string, uuid.UUID, *catalogMemory, func(auth.Role) string) {
	t.Helper()
	mem := ingest.NewMemoryStore()
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000001")
	app := &domain.Application{ID: domain.NewID(), TenantID: tenantID, Name: "Shop", Slug: "shop", Team: team}
	if team != "" { // what a resource states comes together
		app.OnCall, app.Labels = "payments-oncall", map[string]string{"tier": "1"}
	}
	if err := mem.CreateApplication(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(mem)
	tokenFor := func(role auth.Role) string {
		tok := auth.FormatToken(tenantID, "token_"+string(role)+"_for_catalog_tests")
		authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: string(role) + "@acme.example", Role: role, CreatedAt: time.Now().UTC()})
		return tok
	}
	var cm *catalogMemory
	var api *query.API
	if withStore {
		cm = &catalogMemory{MemoryStore: mem, stored: map[uuid.UUID]*store.ApplicationCatalogEntity{}}
		api = query.NewAPIWithAuth(cm, enrich.NewFeedStore(), authn)
	} else {
		api = query.NewAPIWithAuth(mem, enrich.NewFeedStore(), authn)
	}
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	return mux, authn.DefaultAdminToken(tenantID), app.ID, cm, tokenFor
}

const twoComponents = `apiVersion: backstage.io/v1alpha1
kind: Component
metadata: {name: shop}
spec: {type: service, lifecycle: production, owner: payments, system: checkout}
---
apiVersion: backstage.io/v1alpha1
kind: Component
metadata: {name: shop-worker}
spec: {type: service, lifecycle: experimental, owner: 'user:default/jane'}
`

func putCatalog(t *testing.T, mux *http.ServeMux, token, path string, body map[string]any) (int, query.CatalogInfoResponse, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	code, out := callCodeowners(mux, token, "PUT", path, string(raw))
	var res query.CatalogInfoResponse
	_ = json.Unmarshal(out, &res)
	return code, res, string(out)
}

// D193: CI sends catalog-info.yaml; Rampart keeps the entity that describes the application and shows its owner as
// the team, unless the Application resource names one.
func TestCatalogInfoHandler(t *testing.T) {
	mux, admin, app, cm, tokenFor := catalogServer(t, "", true)
	path := "/api/v1/applications/" + app.String() + "/catalog-info"

	// two Components: the one named like the application's slug is chosen
	code, res, raw := putCatalog(t, mux, admin, path, map[string]any{"content": twoComponents})
	if code != http.StatusOK || res.Entity == nil || res.Entity.Ref != "component:default/shop" || res.Entity.Owner != "group:default/payments" ||
		res.Entity.System != "system:default/checkout" || res.Entity.Kind != "Component" || res.Entity.Type != "service" {
		t.Fatalf("PUT: %d %s", code, raw)
	}
	if res.Team != "group:default/payments" || res.TeamSource != "backstage" || len(res.Entities) != 2 || res.UpdatedAt == nil {
		t.Fatalf("team and entities: %s", raw)
	}
	if cm.stored[app] == nil || cm.stored[app].UpdatedBy == "" {
		t.Fatal("not stored with who sent it")
	}
	// naming the other one
	if code, res, raw = putCatalog(t, mux, admin, path, map[string]any{"content": twoComponents, "entity": "component:shop-worker"}); code != http.StatusOK ||
		res.Entity.Ref != "component:default/shop-worker" || res.Team != "user:default/jane" || res.Entity.Lifecycle != "experimental" {
		t.Fatalf("named: %d %s", code, raw)
	}
	// GET reads it back the same, as a viewer
	code, out := callCodeowners(mux, tokenFor(auth.RoleViewer), "GET", path, "")
	var got query.CatalogInfoResponse
	_ = json.Unmarshal(out, &got)
	if code != http.StatusOK || got.Entity == nil || got.Entity.Ref != "component:default/shop-worker" || got.Content != twoComponents || got.TeamSource != "backstage" {
		t.Fatalf("GET: %d %s", code, out)
	}
	// "" removes it
	if code, res, raw = putCatalog(t, mux, admin, path, map[string]any{"content": ""}); code != http.StatusOK || res.Entity != nil || res.Team != "" || res.TeamSource != "" || cm.stored[app] != nil {
		t.Fatalf("remove: %d %s", code, raw)
	}
	if code, out = callCodeowners(mux, admin, "GET", path, ""); code != http.StatusOK || !strings.Contains(string(out), `"entities":[]`) {
		t.Fatalf("GET after removal: %d %s", code, out)
	}
}

// The resource's own team is never replaced by a catalog (D176): the owner is kept and shown, the team stays.
func TestCatalogInfoKeepsTheResourceTeam(t *testing.T) {
	mux, admin, app, _, _ := catalogServer(t, "platform-team", true)
	path := "/api/v1/applications/" + app.String() + "/catalog-info"
	code, res, raw := putCatalog(t, mux, admin, path, map[string]any{"content": twoComponents})
	if code != http.StatusOK || res.Team != "platform-team" || res.TeamSource != "resource" || res.Entity.Owner != "group:default/payments" {
		t.Fatalf("%d %s", code, raw)
	}
	// who is paged, and the labels, are the resource's too; the page has them with or without a file
	if res.OnCall != "payments-oncall" || res.Labels["tier"] != "1" {
		t.Fatalf("on-call and labels: %s", raw)
	}
	code, res, raw = putCatalog(t, mux, admin, path, map[string]any{"content": ""})
	if code != http.StatusOK || res.Entity != nil || res.Team != "platform-team" || res.OnCall != "payments-oncall" || res.Labels["tier"] != "1" {
		t.Fatalf("without a file: %d %s", code, raw)
	}
}

func TestCatalogInfoRefusals(t *testing.T) {
	mux, admin, app, cm, tokenFor := catalogServer(t, "", true)
	path := "/api/v1/applications/" + app.String() + "/catalog-info"
	for _, tc := range []struct {
		name, token, path, body string
		want                    int
		msg                     string
	}{
		{"a viewer cannot send", tokenFor(auth.RoleViewer), path, `{"content":""}`, http.StatusForbidden, ""},
		{"no content", admin, path, `{}`, http.StatusBadRequest, "The body needs"},
		{"unknown field", admin, path, `{"content":"","owner":"x"}`, http.StatusBadRequest, "unknown field"},
		{"not JSON", admin, path, `content: x`, http.StatusBadRequest, ""},
		{"NUL", admin, path, `{"content":"a\u0000b"}`, http.StatusBadRequest, "NUL"},
		{"too large", admin, path, `{"content":"` + strings.Repeat("a", domain.MaxCatalogInfoBytes) + `"}`, http.StatusRequestEntityTooLarge, "1 MiB"},
		{"no owner", admin, path, `{"content":"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: shop}\nspec: {type: service}\n"}`, http.StatusUnprocessableEntity, "spec.owner is required"},
		{"nothing owned", admin, path, `{"content":"apiVersion: v1\nkind: ConfigMap\n"}`, http.StatusUnprocessableEntity, "no Component"},
		{"named entity absent", admin, path, mustJSON(map[string]any{"content": twoComponents, "entity": "billing"}), http.StatusUnprocessableEntity, "component:default/billing is not in the file"},
		{"ambiguous", admin, path, mustJSON(map[string]any{"content": strings.ReplaceAll(twoComponents, "name: shop}", "name: cart}")}), http.StatusUnprocessableEntity, "name the one"},
		{"unknown application", admin, "/api/v1/applications/" + uuid.NewString() + "/catalog-info", `{"content":""}`, http.StatusNotFound, ""},
		{"not an id", admin, "/api/v1/applications/shop/catalog-info", `{"content":""}`, http.StatusNotFound, ""},
	} {
		code, out := callCodeowners(mux, tc.token, "PUT", tc.path, tc.body)
		if code != tc.want || !strings.Contains(string(out), tc.msg) {
			t.Errorf("%s: %d %s", tc.name, code, out)
		}
	}
	if len(cm.stored) != 0 {
		t.Fatalf("a refused request stored something: %+v", cm.stored)
	}
	if code, _ := callCodeowners(mux, "", "GET", path, ""); code != http.StatusUnauthorized {
		t.Errorf("anonymous GET: %d", code)
	}
}

// A store that does not keep it says so (501).
func TestCatalogInfoNeedsAStoreThatKeepsIt(t *testing.T) {
	mux, admin, app, _, _ := catalogServer(t, "", false)
	path := "/api/v1/applications/" + app.String() + "/catalog-info"
	for _, m := range []string{"GET", "PUT"} {
		if code, body := callCodeowners(mux, admin, m, path, `{"content":""}`); code != http.StatusNotImplemented {
			t.Errorf("%s: %d %s", m, code, body)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// The application can be removed between the lookup and the save: that is a 404, as for an unknown id, and any
// other store failure stays a 500 that says nothing of the store.
func TestCatalogInfoSaveFailures(t *testing.T) {
	mux, admin, app, cm, _ := catalogServer(t, "", true)
	path := "/api/v1/applications/" + app.String() + "/catalog-info"
	cm.saveErr = store.ErrNotFound
	if code, _, raw := putCatalog(t, mux, admin, path, map[string]any{"content": twoComponents}); code != http.StatusNotFound || !strings.Contains(raw, "Application not found") {
		t.Fatalf("vanished application: %d %s", code, raw)
	}
	cm.saveErr = errors.New("connection reset by db-7.internal")
	if code, _, raw := putCatalog(t, mux, admin, path, map[string]any{"content": twoComponents}); code != http.StatusInternalServerError || strings.Contains(raw, "db-7") {
		t.Fatalf("store failure: %d %s", code, raw)
	}
	if cm.stored[app] != nil {
		t.Fatal("stored despite the failure")
	}
}
