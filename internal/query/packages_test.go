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
)

// D94: the installed packages, what each may reach and needs, and which connectors use it.
func TestListIntegrationPackages(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant := uuid.New()
	spec := `{"kind":"notifier","runtime":"declarative","version":"1.2.0","description":"Google Chat","secrets":[{"name":"webhookUrl"}],"egress":["chat.googleapis.com"],"send":{"request":{"url":"{{ secrets.webhookUrl }}"}}}`
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "google-chat", Kind: "notifier", Runtime: "declarative", Version: "1.2.0", Spec: []byte(spec)})
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "broken", Kind: "notifier", Runtime: "wasm", Spec: []byte(`{}`), Error: "runtime wasm is tier 2"})
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: uuid.New(), Name: "other-tenant", Spec: []byte(spec)})
	_ = st.SaveConnector(ctx, tenant, domain.Connector{TenantID: tenant, Name: "chat-sec", Type: domain.ConnectorTypePlugin, Spec: domain.ConnectorSpec{Type: domain.ConnectorTypePlugin, Plugin: &domain.PluginConnectorConfig{Name: "google-chat"}}})

	authn := auth.NewAuthenticatorWithStore(st)
	api := query.NewAPIWithAuth(st, nil, authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	req := httptest.NewRequest("GET", "/api/v1/integration-packages", nil)
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenant))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	var out struct {
		Items []query.PackageItem `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Items) != 2 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if p := out.Items[1]; p.Name != "google-chat" || p.Egress[0] != "chat.googleapis.com" || p.Secrets[0] != "webhookUrl" || len(p.UsedBy) != 1 || p.UsedBy[0] != "chat-sec" {
		t.Fatalf("google-chat: %+v", p)
	}
	if out.Items[0].Error == "" {
		t.Fatal("a package that does not validate shows its error")
	}
}

// D98: GET /api/v1/parsers lists the tenant's parser packages after the built-ins, and only that tenant's.
func TestListParsersIncludesTenantPackages(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant, other := uuid.New(), uuid.New()
	spec := `{"kind":"parser","runtime":"mapping","version":"1.0.0","family":"pip-audit","category":"sca",
	  "detect":{"probes":[{"jsonHasKeys":["dependencies"]}]},"input":{"format":"json","records":"$.dependencies[*].vulns[*]","parent":"dep"},
	  "map":{"ruleId":"rec.id","title":"rec.id"}}`
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "pip-audit", Kind: "parser", Runtime: "mapping", Version: "1.0.0", Spec: []byte(spec)})
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: other, Name: "other-tenants", Kind: "parser", Runtime: "mapping", Version: "1.0.0", Spec: []byte(spec)})

	authn := auth.NewAuthenticatorWithStore(st)
	api := query.NewAPIWithAuth(st, nil, authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	req := httptest.NewRequest("GET", "/api/v1/parsers", nil)
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenant))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	var out struct {
		Parsers []struct {
			ID           string `json:"id"`
			SupportLevel string `json:"support_level"`
		} `json:"parsers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var mine, theirs bool
	for _, p := range out.Parsers {
		mine = mine || (p.ID == "mapping:pip-audit" && p.SupportLevel == "community")
		theirs = theirs || p.ID == "mapping:other-tenants"
	}
	if !mine || theirs {
		t.Fatalf("want this tenant's package and not the other's: %s", w.Body.String())
	}
}

// A parser package reaches nothing and needs no secret. Its egress and secrets were nil slices, which JSON writes as
// null, and the Integrations page called join() on null: "This screen failed to render". A list is always a list.
func TestListIntegrationPackages_NoListIsEverNull(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant := uuid.New()
	spec := `{"kind":"parser","runtime":"mapping","version":"1.0.0","description":"pip-audit parser","family":"pip-audit","category":"sca",
	  "detect":{"probes":[{"jsonHasKeys":["dependencies"]}]},"input":{"format":"json","records":"$.dependencies[*].vulns[*]","parent":"dep"},
	  "map":{"ruleId":"rec.id","title":"rec.id"}}`
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "pip-audit", Kind: "parser", Runtime: "mapping", Version: "1.0.0", Spec: []byte(spec)})
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "broken", Kind: "notifier", Runtime: "declarative", Spec: []byte(`{`), Error: "does not parse"})

	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	req := httptest.NewRequest("GET", "/api/v1/integration-packages", nil)
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenant))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	var raw struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || len(raw.Items) != 2 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	parsed := false
	for _, it := range raw.Items {
		for _, k := range []string{"egress", "secrets", "config", "used_by"} {
			if string(it[k]) == "null" || len(it[k]) == 0 {
				t.Errorf("%s of %s is %q: a list must be [], not null (%s)", k, it["name"], it[k], w.Body.String())
			}
		}
		if string(it["description"]) == `"pip-audit parser"` {
			parsed = true
		}
	}
	if !parsed {
		t.Fatal("the parser package spec was not read, so the test did not reach the case it is for")
	}
}

// D190: the package's configSchema is returned in full, so the connector form renders the plugin's config; a package
// without one, or that does not validate, has none.
func TestListIntegrationPackages_ConfigSchema(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant := uuid.New()
	with := `{"kind":"notifier","runtime":"declarative","version":"1.0.0","egress":["chat.example.com"],
	  "configSchema":{"type":"object","required":["space"],"properties":{"space":{"type":"string","description":"the room"},"mode":{"type":"string","enum":["card","text"]},"retries":{"type":"integer"}}},
	  "send":{"request":{"url":"https://chat.example.com/{{ config.space }}"}}}`
	without := `{"kind":"notifier","runtime":"declarative","version":"1.0.0","egress":["chat.example.com"],"send":{"request":{"url":"https://chat.example.com/x"}}}`
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "a-with", Kind: "notifier", Runtime: "declarative", Spec: []byte(with)})
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "b-without", Kind: "notifier", Runtime: "declarative", Spec: []byte(without)})
	_ = st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "c-broken", Kind: "notifier", Runtime: "declarative", Spec: []byte(`{"configSchema":{"type":"object"}}`), Error: "no send"})

	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	req := httptest.NewRequest("GET", "/api/v1/integration-packages", nil)
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenant))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Items) != 3 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	byName := map[string]map[string]any{}
	for _, it := range out.Items {
		byName[it["name"].(string)] = it
	}
	cs, ok := byName["a-with"]["config_schema"].(map[string]any)
	if !ok {
		t.Fatalf("a-with has no config_schema: %v", byName["a-with"])
	}
	props := cs["properties"].(map[string]any)
	mode := props["mode"].(map[string]any)
	if cs["type"] != "object" || len(props) != 3 || props["space"].(map[string]any)["description"] != "the room" || len(mode["enum"].([]any)) != 2 {
		t.Errorf("config_schema = %v", cs)
	}
	if req, _ := cs["required"].([]any); len(req) != 1 || req[0] != "space" {
		t.Errorf("required = %v", cs["required"])
	}
	for _, n := range []string{"b-without", "c-broken"} {
		if v, ok := byName[n]["config_schema"]; ok {
			t.Errorf("%s has a config_schema %v", n, v)
		}
	}
}
