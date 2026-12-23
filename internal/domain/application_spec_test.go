package domain

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestApplicationSpec_ToApplication(t *testing.T) {
	id, tenant := uuid.New(), uuid.New()
	app, err := ApplicationSpec{
		BusinessCriticality: "Critical", DataClassification: []string{"PII", "pci"},
		CompensatingControls: []string{"waf", "apiGateway", "privateNetwork"},
	}.ToApplication(id, tenant, "payments")
	if err != nil {
		t.Fatal(err)
	}
	if app.Name != "payments" || app.BusinessCriticality != "critical" || app.Lifecycle != "production" {
		t.Fatalf("defaults: %+v", app)
	}
	if len(app.DataClassification) != 2 || app.DataClassification[0] != "pii" {
		t.Fatalf("classification: %v", app.DataClassification)
	}
	// The resource spells controls in camelCase, the row in snake_case (D17).
	if app.CompensatingControls[1] != "api_gateway" || app.CompensatingControls[2] != "private_network" {
		t.Fatalf("controls: %v", app.CompensatingControls)
	}
	for name, s := range map[string]ApplicationSpec{
		"unknown criticality":    {BusinessCriticality: "urgent"},
		"unknown classification": {DataClassification: []string{"confidential"}},
		"unknown control":        {CompensatingControls: []string{"antivirus"}},
		"snake_case control":     {CompensatingControls: []string{"api_gateway"}},
	} {
		if _, err := s.ToApplication(id, tenant, "x"); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestApplicationSpec_Selectors(t *testing.T) {
	id, tenant := uuid.New(), uuid.New()
	for name, raw := range map[string]string{
		"workloads are not built": `{"selectors":{"workloads":[{"cluster":"prod"}]}}`,
		"empty pattern":           `{"selectors":{"repositories":[{"url":""}]}}`,
		"match everything":        `{"selectors":{"images":[{"repository":"*"}]}}`,
		"star in the middle":      `{"selectors":{"repositories":[{"url":"https://github.com/*/shop"}]}}`,
	} {
		var s ApplicationSpec
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ToApplication(id, tenant, "x"); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// D102: complianceScope is lower-case, kept in order without duplicates, and a malformed scope is refused.
func TestApplicationSpecComplianceScope(t *testing.T) {
	app, err := ApplicationSpec{ComplianceScope: []string{"pci", "sox", "pci", "iso:27001"}}.ToApplication(uuid.New(), uuid.New(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(app.ComplianceScope, ","); got != "pci,sox,iso:27001" {
		t.Fatalf("scopes %q", got)
	}
	for _, bad := range []string{"PCI", "", "-pci", "pci dss"} {
		if _, err := (ApplicationSpec{ComplianceScope: []string{bad}}).ToApplication(uuid.New(), uuid.New(), "shop"); err == nil {
			t.Errorf("scope %q must be refused", bad)
		}
	}
}

func TestApplicationSpec_Ownership(t *testing.T) {
	id, tn := uuid.New(), uuid.New()
	app, err := ApplicationSpec{Team: " core ", OnCall: "opsgenie:core", Labels: map[string]string{"tier": " 1 ", "acme.com/owner": "x"}}.ToApplication(id, tn, "a")
	if err != nil || app.Team != "core" || app.OnCall != "opsgenie:core" || app.Labels["tier"] != "1" || app.Labels["acme.com/owner"] != "x" {
		t.Fatalf("%+v %v", app, err)
	}
	if app, _ := (ApplicationSpec{}).ToApplication(id, tn, "a"); app.Labels != nil || app.Team != "" {
		t.Fatalf("nothing stated, nothing kept: %+v", app)
	}
	many := map[string]string{}
	for i := 0; i <= maxLabels; i++ {
		many["k"+strconv.Itoa(i)] = "v"
	}
	for name, spec := range map[string]ApplicationSpec{
		"long team":       {Team: strings.Repeat("t", maxTeam+1)},
		"two-line team":   {Team: "a\nb"},
		"long on-call":    {OnCall: strings.Repeat("o", maxOnCall+1)},
		"bad label key":   {Labels: map[string]string{"has space": "v"}},
		"bad label key 2": {Labels: map[string]string{"-x": "v"}},
		"long label":      {Labels: map[string]string{"k": strings.Repeat("v", maxLabelValue+1)}},
		"too many labels": {Labels: many},
	} {
		if _, err := spec.ToApplication(id, tn, "a"); err == nil {
			t.Errorf("%s: expected a refusal", name)
		}
	}
}
