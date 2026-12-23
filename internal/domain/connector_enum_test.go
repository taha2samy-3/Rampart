package domain_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"rampart/internal/domain"
)

func emailConn(mode domain.EmailTLSMode) domain.Connector {
	return domain.Connector{Name: "mail", Type: domain.ConnectorTypeEmail, Spec: domain.ConnectorSpec{
		Type: domain.ConnectorTypeEmail,
		Email: &domain.EmailConnectorConfig{SMTP: domain.EmailSMTPConfig{Host: "smtp.example.com", Port: 587, TLSMode: mode},
			From: "rampart@example.com", To: []string{"appsec@example.com"}},
	}}
}

func webhookConn(format string) domain.Connector {
	return domain.Connector{Name: "hook", Type: domain.ConnectorTypeWebhook, Spec: domain.ConnectorSpec{
		Type:    domain.ConnectorTypeWebhook,
		Webhook: &domain.WebhookConnectorConfig{URL: "https://siem.example.com/rampart", Format: format},
	}}
}

// D190: a value outside the field's enum is refused. Before, "implict" was read as STARTTLS and "Raw" as
// CloudEvents, so a typo changed the behaviour without a word.
func TestConnectorEnumsAreValidated(t *testing.T) {
	for _, mode := range []domain.EmailTLSMode{"", "starttls", "implicit", "insecure"} {
		c := emailConn(mode)
		if err := c.Validate(); err != nil {
			t.Errorf("tlsMode %q refused: %v", mode, err)
		}
	}
	for _, mode := range []domain.EmailTLSMode{"implict", "STARTTLS", "tls", " starttls", "starttls,implicit"} {
		c := emailConn(mode)
		err := c.Validate()
		if !errors.Is(err, domain.ErrConnectorInvalid) || !strings.Contains(err.Error(), "email.smtp.tlsMode must be one of starttls, implicit, insecure") {
			t.Errorf("tlsMode %q: got %v", mode, err)
		}
	}
	for _, f := range []string{"", "cloudevents", "raw"} {
		c := webhookConn(f)
		if err := c.Validate(); err != nil {
			t.Errorf("format %q refused: %v", f, err)
		}
	}
	for _, f := range []string{"Raw", "json", "cloudevent", "raw "} {
		c := webhookConn(f)
		err := c.Validate()
		if !errors.Is(err, domain.ErrConnectorInvalid) || !strings.Contains(err.Error(), "webhook.format must be one of cloudevents, raw") {
			t.Errorf("format %q: got %v", f, err)
		}
	}
}

// propertyAt walks the catalogue schema of one type down a path of property names.
func propertyAt(t *testing.T, typ domain.ConnectorType, path ...string) map[string]any {
	t.Helper()
	for _, e := range domain.ConnectorCatalogue() {
		if e.Type != typ {
			continue
		}
		s := e.ConfigSchema
		for _, p := range path {
			props, _ := s["properties"].(map[string]any)
			next, ok := props[p].(map[string]any)
			if !ok {
				t.Fatalf("%s: no property %s in %v", typ, p, s)
			}
			s = next
		}
		return s
	}
	t.Fatalf("type %s not in the catalogue", typ)
	return nil
}

// The schema the form reads lists the same values Validate accepts: they come from one tag.
func TestCatalogueSchemaCarriesTheEnums(t *testing.T) {
	if got := propertyAt(t, domain.ConnectorTypeEmail, "smtp", "tlsMode")["enum"]; !reflect.DeepEqual(got, []string{"starttls", "implicit", "insecure"}) {
		t.Errorf("tlsMode enum = %v", got)
	}
	if got := propertyAt(t, domain.ConnectorTypeWebhook, "format")["enum"]; !reflect.DeepEqual(got, []string{"cloudevents", "raw"}) {
		t.Errorf("format enum = %v", got)
	}
	if got, ok := propertyAt(t, domain.ConnectorTypeWebhook, "url")["enum"]; ok {
		t.Errorf("url has an enum %v; only tagged fields have one", got)
	}
	// every value the schema lists is accepted, and the type stays a string
	for _, v := range propertyAt(t, domain.ConnectorTypeEmail, "smtp", "tlsMode")["enum"].([]string) {
		c := emailConn(domain.EmailTLSMode(v))
		if err := c.Validate(); err != nil {
			t.Errorf("schema lists %q but Validate refuses it: %v", v, err)
		}
	}
	if typ := propertyAt(t, domain.ConnectorTypeEmail, "smtp", "tlsMode")["type"]; typ != "string" {
		t.Errorf("tlsMode type = %v", typ)
	}
}

// Every catalogue entry carries the example's name and its config block, read from the example itself, so a form
// that starts from them produces what the example shows.
func TestCatalogueExampleBlock(t *testing.T) {
	for _, e := range domain.ConnectorCatalogue() {
		if e.ExampleName == "" {
			t.Errorf("%s: example_name is empty", e.Type)
		}
		if len(e.ExampleConfig) == 0 {
			t.Errorf("%s: example_config is empty; the example has no spec.%s block", e.Type, e.ConfigKey)
		}
		props, _ := e.ConfigSchema["properties"].(map[string]any)
		for k := range e.ExampleConfig {
			if _, ok := props[k]; !ok && props != nil {
				t.Errorf("%s: example key %s is not in the schema", e.Type, k)
			}
		}
	}
	for _, e := range domain.ConnectorCatalogue() {
		if e.Type != domain.ConnectorTypeEmail {
			continue
		}
		smtp, _ := e.ExampleConfig["smtp"].(map[string]any)
		if e.ExampleName != "email-appsec" || smtp["host"] != "smtp.example.com" || smtp["port"] != float64(587) || smtp["tlsMode"] != "starttls" {
			t.Errorf("email example block = %q %v", e.ExampleName, e.ExampleConfig)
		}
		if to, _ := e.ExampleConfig["to"].([]any); len(to) != 1 || to[0] != "appsec@example.com" {
			t.Errorf("email example to = %v", e.ExampleConfig["to"])
		}
	}
}
