package automation

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

const tag = `"actions":{"addTags":["x"]}`

func TestParse_RefusesWhatCouldNotBeDone(t *testing.T) {
	for name, c := range map[string]struct{ spec, want string }{ // want "": accepted
		"the least":                   {`{"condition":"finding.kev",` + tag + `}`, ""},
		"no condition":                {`{` + tag + `}`, "condition must be"},
		"not a condition":             {`{"condition":"finding.title",` + tag + `}`, "true or false"},
		"a misspelt field":            {`{"condition":"finding.sevrity == 'high'",` + tag + `}`, "sevrity"},
		"a misspelt app field":        {`{"condition":"app.internet_facingg",` + tag + `}`, "condition"},
		"an unknown setting":          {`{"condition":"true","when":"now",` + tag + `}`, "when"},
		"an unknown mode":             {`{"condition":"true","mode":"audit",` + tag + `}`, "mode"},
		"an unknown trigger":          {`{"condition":"true","triggers":["schedule"],` + tag + `}`, "trigger"},
		"a priority out of range":     {`{"condition":"true","priority":1001,` + tag + `}`, "priority"},
		"no action":                   {`{"condition":"true","actions":{}}`, "at least one action"},
		"an unknown action":           {`{"condition":"true","actions":{"delete":true}}`, "delete"},
		"accepting a risk":            {`{"condition":"true","actions":{"setState":{"state":"risk_accepted","note":"n"}}}`, "risk_accepted"},
		"fixed":                       {`{"condition":"true","actions":{"setState":{"state":"fixed","note":"n"}}}`, "fixed"},
		"duplicate":                   {`{"condition":"true","actions":{"setState":{"state":"duplicate","note":"n"}}}`, "duplicate"},
		"a decision with no note":     {`{"condition":"true","actions":{"setState":{"state":"out_of_scope"}}}`, "note"},
		"no justification":            {`{"condition":"true","actions":{"setState":{"state":"not_affected","note":"n"}}}`, "justification"},
		"a made-up justification":     {`{"condition":"true","actions":{"setState":{"state":"not_affected","justification":"because","note":"n"}}}`, "justification"},
		"not affected":                {`{"condition":"true","actions":{"setState":{"state":"not_affected","justification":"vulnerable_code_not_present","note":"n"}}}`, ""},
		"open":                        {`{"condition":"true","actions":{"setState":{"state":"open","note":"n"}}}`, ""},
		"a severity with no reason":   {`{"condition":"true","actions":{"setSeverity":{"severity":"low"}}}`, "reason"},
		"an unknown severity":         {`{"condition":"true","actions":{"setSeverity":{"severity":"huge","reason":"r"}}}`, "severity"},
		"a tag that is too long":      {`{"condition":"true","actions":{"addTags":["` + strings.Repeat("a", 65) + `"]}}`, "tag"},
		"an owner without an address": {`{"condition":"true","actions":{"setOwner":"bob"}}`, "owner"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(c.spec))
			if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestParse_StartsAsASimulationOfNewFindings(t *testing.T) {
	p, err := Parse([]byte(`{"condition":"true",` + tag + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Spec.Mode != ModeSimulate || !p.Spec.IsEnabled() || !p.On(TriggerCreated) || p.On(TriggerUpdated) {
		t.Errorf("defaults: %+v", p.Spec)
	}
}

func TestMatch_ReadsTheFindingAndItsApplication(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cve := "CVE-2021-44228"
	f := &domain.Finding{Category: domain.CategorySCA, Severity: domain.SeverityCritical, RiskBand: domain.SeverityCritical, RiskScore: 950, State: domain.StateOpen,
		RuleScannerFamily: "trivy", RuleID: cve, VulnerabilityID: &cve, KEV: true, Decision: "act", Track: "main", CWEs: []int{502}, FirstSeen: now.Add(-49 * time.Hour),
		Location: domain.Location{Package: &domain.PackageLocation{Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0", FixedVersion: "2.17.1"}}}
	secret := &domain.Finding{Category: domain.CategorySecret, Severity: domain.SeverityHigh, State: domain.StateOpen, FirstSeen: now.Add(time.Hour),
		Location: domain.Location{Code: &domain.CodeLocation{FilePath: "test/key.pem"}}}
	exposed := risk.AppInput{Criticality: "critical", InternetFacing: true, Environment: "production"}
	for cond, want := range map[string]struct{ sca, secret bool }{
		`finding.risk_band == "critical" && app.internet_facing`:                          {true, false},
		`finding.vulnerability == "CVE-2021-44228" && finding.kev`:                        {true, false},
		`finding.purl.startsWith("pkg:maven/") && finding.fixed_version != ""`:            {true, false},
		`finding.decision == "act"`:                                                       {true, false},
		`finding.decision == ""`:                                                          {false, true},
		`502 in finding.cwes`:                                                             {true, false},
		`finding.age_days == 2`:                                                           {true, false},
		`finding.age_days == 0`:                                                           {false, true}, // a date in the future is not a negative age
		`finding.category == "secret" && finding.file.matches("^(test|fixtures)/")`:       {false, true},
		`size(finding.tags) == 0 && size(finding.codeowners) == 0 && finding.owner == ""`: {true, true},
		`app.environment == "staging"`:                                                    {false, false},
	} {
		p, err := Parse([]byte(`{"condition":` + quote(cond) + `,` + tag + `}`))
		if err != nil {
			t.Errorf("%s: %v", cond, err)
			continue
		}
		for name, c := range map[string]struct {
			f    *domain.Finding
			want bool
		}{"sca": {f, want.sca}, "secret": {secret, want.secret}} {
			if got, err := p.Match(FindingOf(c.f, now), exposed); err != nil || got != c.want {
				t.Errorf("%s on %s: %v %v, want %v", cond, name, got, err, c.want)
			}
		}
	}
}

// A condition that cannot be decided is an error for the caller to count, not a "no".
func TestMatch_AnUndecidedConditionIsAnError(t *testing.T) {
	p, err := Parse([]byte(`{"condition":"finding.cwes[0] == 79",` + tag + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if hit, err := p.Match(FindingOf(&domain.Finding{}, time.Now()), risk.AppInput{}); err == nil || hit {
		t.Errorf("got %v %v", hit, err)
	}
}

func TestRequest_AddsToTheTagsAndLeavesTheRest(t *testing.T) {
	p, err := Parse([]byte(`{"condition":"true","actions":{"addTags":["auto","kept"],"setSeverity":{"severity":"low","reason":"test code"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	f := &domain.Finding{ID: domain.NewID(), State: domain.StateOpen, Severity: domain.SeverityHigh, Owner: "a@example.com", Tags: []string{"kept", "old"}}
	events, err := domain.ApplyTriage(f, p.Spec.Actions.Request(f), "policy:p", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Tags, []string{"auto", "kept", "old"}) || f.Severity != domain.SeverityLow || f.State != domain.StateOpen || f.Owner != "a@example.com" {
		t.Errorf("the finding is now %+v", f)
	}
	for _, e := range events {
		if e.Actor != "policy:p" {
			t.Errorf("the timeline must name the policy: %q", e.Actor)
		}
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

func TestParse_EverySeverityAndStateCanBeSet(t *testing.T) {
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if _, err := Parse([]byte(`{"condition":"true","actions":{"setSeverity":{"severity":"` + s + `","reason":"r"}}}`)); err != nil {
			t.Errorf("severity %s: %v", s, err)
		}
	}
	for _, s := range states {
		extra := ""
		if s == "not_affected" {
			extra = `,"justification":"vulnerable_code_not_in_execute_path"`
		}
		if _, err := Parse([]byte(`{"condition":"true","actions":{"setState":{"state":"` + s + `","note":"n"` + extra + `}}}`)); err != nil {
			t.Errorf("state %s: %v", s, err)
		}
	}
}
