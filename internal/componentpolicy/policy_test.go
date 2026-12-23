package componentpolicy_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"rampart/internal/componentpolicy"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

func spec(kv ...string) []byte {
	m := map[string]string{"condition": "component.direct"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	return b
}

func TestParse_DefaultsAndSeverity(t *testing.T) {
	p, err := componentpolicy.Parse(spec())
	if err != nil {
		t.Fatal(err)
	}
	if s := p.Spec; s.Mode != "audit" || s.Category != "supply_chain" || s.Severity != "medium" || !s.IsEnabled() || s.EffectiveSeverity() != domain.SeverityInfo {
		t.Errorf("defaults: %+v", s)
	}
	if p, _ = componentpolicy.Parse(spec("mode", "audit", "severity", "critical")); p.Spec.EffectiveSeverity() != domain.SeverityInfo {
		t.Error("audit must make info findings, whatever the severity")
	}
	if p, _ = componentpolicy.Parse(spec("mode", "enforce", "severity", "critical")); p.Spec.EffectiveSeverity() != domain.SeverityCritical {
		t.Error("enforce must use the severity")
	}
	if p, _ = componentpolicy.Parse([]byte(`{"enabled":false,"condition":"true"}`)); p.Spec.IsEnabled() {
		t.Error("enabled: false must switch it off")
	}
}

func TestParse_Refusals(t *testing.T) {
	for name, c := range map[string]struct{ raw, want string }{
		"no condition":           {`{}`, "condition must be"},
		"blank condition":        {string(spec("condition", "  ")), "condition must be"},
		"too long":               {string(spec("condition", strings.Repeat("true||", 1500)+"true")), "condition must be"},
		"not CEL":                {string(spec("condition", "component.name ==")), "condition"},
		"not a boolean":          {string(spec("condition", "component.name")), "not string"},
		"not a boolean from app": {string(spec("condition", "app.environment")), "not true or false"},
		"misspelt field":         {string(spec("condition", "component.licenceGroups.size() > 0")), "undefined field 'licenceGroups'"},
		"a field that was wrong": {string(spec("condition", "component.ageInDays > 30")), "undefined field 'ageInDays'"},
		"wrong type":             {string(spec("condition", "component.direct == 'yes'")), "no matching overload"},
		"misspelt app field":     {string(spec("condition", "app.criticallity == 'high'")), "no such key"},
		"another variable":       {string(spec("condition", "finding.severity == 'high'")), "undeclared reference"},
		"too expensive":          {string(spec("condition", costly())), "cost"},
		"mode":                   {string(spec("mode", "block")), `mode "block"`},
		"category":               {string(spec("category", "sca")), `category "sca"`},
		"severity":               {string(spec("severity", "urgent")), `severity "urgent"`},
		"long title":             {string(spec("title", strings.Repeat("x", 201))), "title is longer"},
		"unknown field":          {`{"condition":"true","rules":[]}`, "rules"},
		"not JSON":               {`nope`, "invalid character"},
	} {
		if _, err := componentpolicy.Parse([]byte(c.raw)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to say %q", name, err, c.want)
		}
	}
}

func costly() string {
	list := "[" + strings.TrimSuffix(strings.Repeat("1,", 40), ",") + "]"
	return fmt.Sprintf("%s.all(a, %s.all(b, %s.all(c, a+b+c > 0)))", list, list, list)
}

func TestMatch(t *testing.T) {
	gpl := componentpolicy.Component{Purl: "pkg:npm/%40acme/a@1.2.0?os=x", PurlBase: "pkg:npm/%40acme/a", Type: "library", Name: "a", Version: "1.2.0", License: "GPL-3.0-only",
		Licenses: []string{"GPL-3.0-only"}, LicenseExpression: "GPL-3.0-only", LicenseGroups: []string{"strong-copyleft"}, Direct: true, Scope: "required",
		Hashes: map[string]string{"SHA-256": "ab"}, Supplier: "Acme", CPE: "cpe:2.3:a:acme:a", Internal: true, LatestVersion: "3.0.0", Outdated: "major", AgeDays: 800}
	app := risk.AppInputOf(&domain.Application{BusinessCriticality: "High", Environment: "Production", Attributes: map[string]any{"team": "pay"}})
	empty := componentpolicy.Component{AgeDays: componentpolicy.UnknownAge}
	for cond, want := range map[string]struct{ full, none bool }{
		`"strong-copyleft" in component.licenseGroups && component.scope != "excluded"`: {true, false},
		`component.purlBase in ["pkg:npm/event-stream", "pkg:npm/%40acme/a"]`:           {true, false},
		`component.licenses.exists(l, l.startsWith("GPL-"))`:                            {true, false},
		`component.license == "" && component.licenses.size() == 0`:                     {false, true},
		`component.outdated == "major" && component.latestVersion == "3.0.0"`:           {true, false},
		`component.ageDays > 730`:                                                                         {true, false},
		`component.ageDays >= 0 && component.ageDays < 7`:                                                 {false, false},
		`component.ageDays == -1`:                                                                         {false, true},
		`component.internal && component.direct && component.type == "library"`:                           {true, false},
		`"SHA-256" in component.hashes && component.hashes["SHA-256"] == "ab"`:                            {true, false},
		`component.supplier == "Acme" && component.cpe.contains("acme")`:                                  {true, false},
		`component.licenseExpression == "GPL-3.0-only" && component.name + component.version == "a1.2.0"`: {true, false},
		`component.purl.contains("os=x")`:                                                                 {true, false},
		`app.environment == "production" && app.criticality == "high"`:                                    {true, true},
		`attr(app.attributes, "team", "") == "pay" && component.direct`:                                   {true, false},
		`attr(app.attributes, "absent", "") == "pay"`:                                                     {false, false},
	} {
		p, err := componentpolicy.Parse(spec("condition", cond))
		if err != nil {
			t.Errorf("%s: %v", cond, err)
			continue
		}
		if got, err := p.Match(gpl, app); err != nil || got != want.full {
			t.Errorf("%s: full component %v %v, want %v", cond, got, err, want.full)
		}
		if got, err := p.Match(empty, app); err != nil || got != want.none {
			t.Errorf("%s: empty component %v %v, want %v", cond, got, err, want.none)
		}
	}
}

// What cannot be decided is an error and never "no": a "no" would close findings.
func TestMatch_AnUndecidedConditionIsAnError(t *testing.T) {
	p, err := componentpolicy.Parse(spec("condition", `component.hashes["SHA-256"] != "bad"`))
	if err != nil {
		t.Fatal(err)
	}
	if hit, err := p.Match(componentpolicy.Component{Name: "no hashes"}, risk.AppInput{}); err == nil || hit {
		t.Errorf("a missing hash: %v %v, want an error", hit, err)
	}
}

func TestABanListOf250PackagesIsWithinTheLimits(t *testing.T) {
	var names []string
	for i := range 250 {
		names = append(names, fmt.Sprintf(`"pkg:npm/bad-%d"`, i))
	}
	if _, err := componentpolicy.Parse(spec("condition", "component.purlBase in ["+strings.Join(names, ",")+"]")); err != nil {
		t.Error(err)
	}
}
