package domain_test

import (
	"strings"
	"testing"

	"rampart/internal/domain"
)

func ptr[T any](v T) *T { return &v }

// D224: a setting is applied or refused. Before, every value below was stored and did nothing.
func TestIngestionPolicy_Validate(t *testing.T) {
	good := []domain.IngestionPolicy{
		{},
		{MinimumSeverity: "info"}, {MinimumSeverity: "critical"},
		{CloseScope: "asset"},
		{FieldMerge: "scanner"}, {FieldMerge: "keep"},
		{MaxReportBytes: ptr[int64](1)},
		{MaxSilenceDays: ptr(1)}, {MaxSilenceDays: ptr(365)},
		{AcceptedFormats: []string{"sarif", "cluster:trivy"}},
		{CloseOldFindings: ptr(false), DoNotReactivate: ptr(true)},
	}
	for _, p := range good {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	bad := map[string]domain.IngestionPolicy{
		"minimumSeverity must be":        {MinimumSeverity: "severe"},
		`got "unknown"`:                  {MinimumSeverity: "unknown"},
		`got "HIGH"`:                     {MinimumSeverity: "HIGH"},
		"application is not supported":   {CloseScope: "application"},
		"closeScope must be asset":       {CloseScope: "tenant"},
		"fieldMerge must be":             {FieldMerge: "merge"},
		"maxReportBytes must be":         {MaxReportBytes: ptr[int64](0)},
		"got -5":                         {MaxReportBytes: ptr[int64](-5)},
		"maxSilenceDays must be":         {MaxSilenceDays: ptr(0)},
		"between 1 and 365, got 366":     {MaxSilenceDays: ptr(366)},
		"is not the name of a parser":    {AcceptedFormats: []string{"sarif", ""}},
		`" sarif" is not the name`:       {AcceptedFormats: []string{" sarif"}},
		"acceptedFormats has at most 50": {AcceptedFormats: strings.Split(strings.Repeat("a,", 50)+"a", ",")},
	}
	for want, p := range bad {
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: got %v, want an error with %q", p, err, want)
		}
	}
	if err := (*domain.IngestionPolicy)(nil).Validate(); err != nil {
		t.Errorf("no policy: %v", err)
	}
}

func TestIngestionPolicy_DefaultsAreTheOldBehaviour(t *testing.T) {
	for name, p := range map[string]*domain.IngestionPolicy{"none": nil, "empty": {}} {
		if !p.ClosesOldFindings() || !p.Reactivates() || p.Merge() != "scanner" || p.StricterSeverity("") != "" ||
			p.ReportLimit(100) != 100 || !p.AcceptsFormat("cluster:trivy") {
			t.Errorf("%s: the defaults changed", name)
		}
	}
	explicit := &domain.IngestionPolicy{CloseOldFindings: ptr(true), DoNotReactivate: ptr(false), FieldMerge: "scanner"}
	if !explicit.ClosesOldFindings() || !explicit.Reactivates() || explicit.Merge() != "scanner" {
		t.Error("a default written out is still the default")
	}
	set := &domain.IngestionPolicy{CloseOldFindings: ptr(false), DoNotReactivate: ptr(true), FieldMerge: "keep"}
	if set.ClosesOldFindings() || set.Reactivates() || set.Merge() != "keep" {
		t.Error("a setting is not read")
	}
}

// D22: a client may tighten the source's minimum, never loosen it.
func TestIngestionPolicy_StricterSeverity(t *testing.T) {
	for _, c := range []struct{ source, token, want domain.Severity }{
		{"", "", ""}, {"", "high", "high"}, {"medium", "", "medium"},
		{"medium", "critical", "critical"}, {"high", "low", "high"}, {"low", "low", "low"}, {"medium", "nonsense", "medium"},
	} {
		p := &domain.IngestionPolicy{MinimumSeverity: string(c.source)}
		if got := p.StricterSeverity(c.token); got != c.want {
			t.Errorf("source %q, token %q: %q, want %q", c.source, c.token, got, c.want)
		}
	}
}

func TestIngestionPolicy_ReportLimitOnlyLowers(t *testing.T) {
	for _, c := range []struct{ own, want int64 }{{10, 10}, {100, 100}, {1000, 100}, {0, 100}, {-1, 100}} {
		if got := (&domain.IngestionPolicy{MaxReportBytes: &c.own}).ReportLimit(100); got != c.want {
			t.Errorf("own %d under a platform limit of 100: %d, want %d", c.own, got, c.want)
		}
	}
}

func TestIngestionPolicy_AcceptsFormat(t *testing.T) {
	p := &domain.IngestionPolicy{AcceptedFormats: []string{"trivy", "CycloneDX", "mapping:acme", "sbom-spdx"}}
	for id, want := range map[string]bool{
		"cluster:trivy": true, "mapping:trivy": true, "trivy": true, "cluster:sbom-cyclonedx": true, "mapping:acme": true, "cluster:sbom-spdx": true,
		"cluster:acme": false, "cluster:grype": false, "cluster:sbom-syft": false, "cluster:trivy-operator": false, "": false,
	} {
		if got := p.AcceptsFormat(id); got != want {
			t.Errorf("%q: %v, want %v", id, got, want)
		}
	}
}
