package connectors_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

// D189: a tracker described only as an IntegrationPackage is chosen by the resolver like any tracker (the connector
// with ticketing.onCritical) and opens a ticket with Rampart's link, label and project, with no Go code for that tool.
func TestPluginTrackerResolvesAndOpensATicket(t *testing.T) {
	var got map[string]any
	var hits int
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"SEC-9","web":"https://tickets.example/SEC-9"}`))
	}))
	defer srv.Close()
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant := uuid.New()
	if err := st.CreateTenant(ctx, &domain.Tenant{ID: tenant, Slug: "acme"}); err != nil {
		t.Fatal(err)
	}
	tracker := `{"kind":"tracker","runtime":"declarative","version":"1.0.0","secrets":[{"name":"token"}],"egress":["localhost"],
	 "configSchema":{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}},
	 "tracker":{"create":{"request":{"url":"{{ config.url }}/api/issues","headers":{"Authorization":"Bearer {{ secrets.token }}"},
	   "json":{"title":"{{ issue.title }}","project":"{{ issue.project }}","link":"{{ issue.url }}","label":"{{ issue.label }}","severity":"{{ issue.severity }}"}},
	  "expect":"status == 201","result":{"key":"body.id","url":"body.web"}}}}`
	notifier := `{"kind":"notifier","runtime":"declarative","version":"1.0.0","egress":["localhost"],"send":{"request":{"url":"https://localhost/x"}}}`
	for name, spec := range map[string]string{"tickets": tracker, "chat": notifier} {
		if err := st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: name, Runtime: "declarative", Version: "1.0.0", Spec: []byte(spec)}); err != nil {
			t.Fatal(err)
		}
	}
	save := func(name, pkg string, onCritical bool, cfg string) {
		t.Helper()
		var secrets map[string]domain.SecretKeyRef
		if pkg == "tickets" {
			secrets = map[string]domain.SecretKeyRef{"token": {Name: "t", Key: "k"}}
		}
		if err := st.SaveConnector(ctx, tenant, domain.Connector{TenantID: tenant, Name: name, Type: domain.ConnectorTypePlugin, Spec: domain.ConnectorSpec{
			Type: domain.ConnectorTypePlugin, Plugin: &domain.PluginConnectorConfig{Name: pkg, Config: json.RawMessage(cfg), Secrets: secrets},
			Ticketing: &domain.ConnectorTicketingPolicy{OnCritical: onCritical, Project: "SEC", Projects: map[string]string{"shop": "SHOP"}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	// A notifier plugin with onCritical is not a tracker: it is neither chosen nor counted.
	save("chat-sec", "chat", true, `{}`)
	save("tickets-sec", "tickets", true, `{"url":"`+base+`"}`)

	secrets := &mockSecretResolver{secrets: map[string][]byte{tenant.String() + ":connector:tickets-sec:token": []byte("tok-1")}}
	client := connectors.NewSafeClientWithConfig(connectors.SafeClientConfig{AllowLoopback: true, Allowlist: &domain.PlatformSSRFAllowlist{AllowLoopback: true}})
	resolver := connectors.NewDefaultTrackerResolver(st, secrets, client, "https://rampart.example")
	tr, err := resolver.ResolveTracker(ctx, tenant)
	if err != nil || tr == nil {
		t.Fatalf("resolve: %v %v", tr, err)
	}
	if tr.Name() != "tickets-sec" {
		t.Fatalf("resolved %q", tr.Name())
	}
	f := &domain.Finding{ID: uuid.New(), Title: "Log4Shell in checkout", Severity: domain.SeverityCritical}
	key, link, err := tr.CreateIssue(ctx, f, "shop")
	if err != nil || key != "SEC-9" || link != "https://tickets.example/SEC-9" || hits != 1 {
		t.Fatalf("create: %q %q %v (hits %d)", key, link, err, hits)
	}
	if auth != "Bearer tok-1" || got["title"] != "Log4Shell in checkout" || got["project"] != "SHOP" || got["severity"] != "critical" ||
		got["label"] != connectors.FindingLabel(f.ID) || got["link"] != "https://rampart.example/t/acme/findings/"+f.ID.String() {
		t.Fatalf("the ticket: auth %q, %v", auth, got)
	}
	if mp, ok := tr.(interface{ MaxPerHour() int }); !ok || mp.MaxPerHour() != 0 {
		t.Fatal("the policy's hourly cap is exposed to the outbox")
	}

	// Two tracker connectors with onCritical: refused, as for every tracker.
	save("tickets-2", "tickets", true, `{"url":"`+base+`"}`)
	if _, err := resolver.ResolveTracker(ctx, tenant); err == nil || !strings.Contains(err.Error(), "exactly one tracker") {
		t.Fatalf("two trackers: %v", err)
	}
	save("tickets-2", "tickets", false, `{"url":"`+base+`"}`)

	// A package that no longer validates is an error, not a silent "no tracker".
	if err := st.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant, Name: "tickets", Runtime: "declarative", Version: "1.0.0",
		Spec: []byte(tracker), Error: "refused by the operator"}); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveTracker(ctx, tenant); err == nil || !strings.Contains(err.Error(), "does not validate") {
		t.Fatalf("an invalid package: %v", err)
	}
}
