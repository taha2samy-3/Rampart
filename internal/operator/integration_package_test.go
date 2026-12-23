package operator_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
)

// D94: a package installs as data, a plugin connector is checked against it, and its declared secrets are synced
// under their own names.
func TestIntegrationPackageAndPluginConnector(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	secrets := operator.NewMockSecretProvider()
	secStore := newMemorySecretStore()
	op := operator.NewOperator(store, secrets, secStore, nil)
	if _, err := op.ReconcileTenant(ctx, &operator.TenantCR{Metadata: operator.Metadata{Name: "acme"}, Spec: operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"acme-ns"}}}); err != nil {
		t.Fatal(err)
	}
	spec := map[string]any{}
	_ = json.Unmarshal([]byte(`{"kind":"notifier","runtime":"declarative","version":"1.0.0","secrets":[{"name":"webhookUrl"}],
		"egress":["chat.googleapis.com"],"send":{"request":{"url":"{{ secrets.webhookUrl }}","json":{"text":"{{ message.title }}"}}}}`), &spec)
	st, err := op.ReconcileIntegrationPackage(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "google-chat", Namespace: "acme-ns", Generation: 1}, Spec: spec})
	if err != nil || st.GetCondition("Ready").Status != "True" {
		t.Fatalf("package: %+v %v", st, err)
	}
	bad, _ := op.ReconcileIntegrationPackage(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "runs-code", Namespace: "acme-ns"}, Spec: map[string]any{"kind": "notifier", "runtime": "wasm", "version": "1.0.0", "egress": []any{"a.example"}}})
	if c := bad.GetCondition("Ready"); c.Status != "False" || c.Reason != "InvalidSpec" {
		t.Fatalf("a code runtime in a tenant namespace is refused: %+v", c)
	}

	conn := func(name, pkg string, secs map[string]domain.SecretKeyRef) *operator.ConnectorCR {
		return &operator.ConnectorCR{Metadata: operator.Metadata{Name: name, Namespace: "acme-ns", Generation: 1},
			Spec: domain.ConnectorSpec{Type: domain.ConnectorTypePlugin, Plugin: &domain.PluginConnectorConfig{Name: pkg, Secrets: secs}}}
	}
	secrets.Secrets["acme-ns/chat:url"] = []byte("https://chat.googleapis.com/v1/spaces/x")
	ok, err := op.ReconcileConnector(ctx, conn("chat-sec", "google-chat", map[string]domain.SecretKeyRef{"webhookUrl": {Name: "chat", Key: "url"}}))
	if err != nil || ok.GetCondition("Ready").Status != "True" || ok.GetCondition("Connected").Reason != "NotProbed" {
		t.Fatalf("plugin connector: %+v %v", ok.Conditions, err)
	}
	tn, _ := store.GetTenantByNamespace(ctx, "acme-ns")
	if b := secStore.secrets[tn.ID.String()+":connector:chat-sec:webhookUrl"]; string(b) != "https://chat.googleapis.com/v1/spaces/x" {
		t.Fatalf("the declared secret is synced under its name: %q", b)
	}
	// D189: a tracker package installs, and a plugin connector may name it; it is not claimed to be connected.
	trackerSpec := map[string]any{}
	_ = json.Unmarshal([]byte(`{"kind":"tracker","runtime":"declarative","version":"1.0.0","secrets":[{"name":"apiKey"}],"egress":["redmine.acme.example"],
		"tracker":{"create":{"request":{"url":"https://redmine.acme.example/issues.json","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"},
		"json":{"issue":{"subject":"{{ issue.title }}"}}},"result":{"key":"string(body.issue.id)"}}}}`), &trackerSpec)
	if st, err := op.ReconcileIntegrationPackage(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "redmine", Namespace: "acme-ns", Generation: 1}, Spec: trackerSpec}); err != nil || st.GetCondition("Ready").Status != "True" {
		t.Fatalf("tracker package: %+v %v", st, err)
	}
	secrets.Secrets["acme-ns/redmine:key"] = []byte("k-1")
	tk, err := op.ReconcileConnector(ctx, conn("redmine-sec", "redmine", map[string]domain.SecretKeyRef{"apiKey": {Name: "redmine", Key: "key"}}))
	if err != nil || tk.GetCondition("Ready").Status != "True" || tk.GetCondition("Connected").Status != "Unknown" || !strings.Contains(tk.GetCondition("Connected").Message, "tracker") {
		t.Fatalf("tracker plugin connector: %+v %v", tk.Conditions, err)
	}
	if b := secStore.secrets[tn.ID.String()+":connector:redmine-sec:apiKey"]; string(b) != "k-1" {
		t.Fatalf("the tracker's secret is synced: %q", b)
	}
	// A tracker without create does not install, and a connector naming it is refused.
	noCreate := map[string]any{"kind": "tracker", "runtime": "declarative", "version": "1.0.0", "egress": []any{"a.example"}, "tracker": map[string]any{}}
	if st, _ := op.ReconcileIntegrationPackage(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "no-create", Namespace: "acme-ns"}, Spec: noCreate}); st.GetCondition("Ready").Reason != "InvalidSpec" {
		t.Fatalf("a tracker without create: %+v", st.Conditions)
	}

	for _, c := range []struct {
		why string
		cr  *operator.ConnectorCR
	}{
		{"PackageInvalid", conn("d", "no-create", nil)}, // a tracker without create
		{"UnknownIntegration", conn("a", "no-such", nil)},
		{"PackageInvalid", conn("b", "runs-code", nil)},
		{"InvalidSpec", conn("c", "google-chat", nil)}, // the declared secret is missing
		{"InvalidSpec", conn("e", "redmine", nil)},     // the tracker's declared secret is missing
	} {
		st, _ := op.ReconcileConnector(ctx, c.cr)
		if got := st.GetCondition("Ready"); got.Status != "False" || got.Reason != c.why {
			t.Errorf("%s (%s): %+v", c.why, c.cr.Metadata.Name, got)
		}
	}
}
