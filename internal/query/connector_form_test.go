package query_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// D190: the connector form in the UI writes YAML in one style (strings double-quoted, lists as JSON flow). The
// files under testdata/connector-form are what the form writes for two inputs (web/src/features/connectors/
// schemaForm.test.ts checks that byte for byte); here the server must accept them and read the same values back.
func TestConnectorFormOutputIsAccepted(t *testing.T) {
	st := ingest.NewMemoryStore()
	authn := auth.NewAuthenticatorWithStore(st)
	tenantID := domain.NewID()
	tok := auth.FormatToken(tenantID, "viewer_token_for_connector_form")
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "reader", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	validate := func(body string) map[string]any {
		t.Helper()
		wrapped, _ := json.Marshal(map[string]string{"resource": body})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/connectors/validate", strings.NewReader(string(wrapped)))
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
			t.Fatalf("validate: %d %s", w.Code, w.Body.String())
		}
		return out
	}
	read := func(name string) (string, domain.ConnectorSpec) {
		t.Helper()
		raw, err := os.ReadFile("testdata/connector-form/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var res struct {
			Metadata struct{ Name string } `json:"metadata"`
			Spec     domain.ConnectorSpec  `json:"spec"`
		}
		if err := yaml.Unmarshal(raw, &res); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Metadata.Name == "" {
			t.Fatalf("%s: no name", name)
		}
		return string(raw), res.Spec
	}

	body, spec := read("webhook.yaml")
	if out := validate(body); out["valid"] != true {
		t.Fatalf("webhook.yaml refused: %v", out)
	}
	if w := spec.Webhook; w == nil || w.URL != "https://siem.example.com/rampart" || w.Format != "raw" || w.SecretRef.Name != "siem-key" ||
		w.SecretRef.Key != "secret" || w.Headers["X-Env"] != "prod" || w.Headers["X-Team"] != "appsec: core" {
		t.Errorf("webhook read back as %+v", spec.Webhook)
	}
	// the same file with a value outside the enum is refused with the reason
	if out := validate(strings.Replace(body, `format: "raw"`, `format: "Raw"`, 1)); out["valid"] != false || !strings.Contains(out["error"].(string), "format must be one of") {
		t.Errorf("format Raw: %v", out)
	}

	body, spec = read("email.yaml")
	if out := validate(body); out["valid"] != true {
		t.Fatalf("email.yaml refused: %v", out)
	}
	if e := spec.Email; e == nil || e.SMTP.Port != 465 || e.SMTP.TLSMode != domain.EmailTLSModeImplicit || e.SMTP.CredentialsSecretRef.Name != "smtp-creds" ||
		e.From != "rampart@example.com" || len(e.To) != 2 || e.To[1] != "oncall@example.com" {
		t.Errorf("email read back as %+v", spec.Email)
	}
	if out := validate(strings.Replace(body, `tlsMode: "implicit"`, `tlsMode: "implict"`, 1)); out["valid"] != false || !strings.Contains(out["error"].(string), "tlsMode must be one of") {
		t.Errorf("tlsMode implict: %v", out)
	}
	// a quoted port is a string, and the server refuses it rather than guessing: the form writes numbers bare
	if out := validate(strings.Replace(body, "port: 465", `port: "465"`, 1)); out["valid"] != false {
		t.Errorf("a quoted port was accepted: %v", out)
	}
}

// Words YAML 1.1 reads as booleans or null stay strings when written the way the form writes them.
func TestConnectorFormQuotingKeepsStrings(t *testing.T) {
	for _, s := range []string{"yes", "no", "on", "off", "null", "~", "#appsec", "1.0", "0x1F", "a: b", "- x", "日本", "tab\there", `back\slash "q"`} {
		b, _ := json.Marshal(s) // the form writes JSON.stringify(s)
		var got map[string]any
		if err := yaml.Unmarshal([]byte("v: "+string(b)), &got); err != nil || got["v"] != s {
			t.Errorf("%q: read back %#v (%v)", s, got["v"], err)
		}
	}
}
