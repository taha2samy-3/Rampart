package query

import (
	"sort"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
)

// D101: coverage folds into one row per kind of testing, in a fixed order; a kind nobody scanned stays as a gap;
// an unclassified family counts for the categories of what it produced; open findings land on their category.
func TestScanCoverage(t *testing.T) {
	now := time.Now().UTC()
	d := domain.AppDetail{
		Coverage: []domain.CoverageRow{
			{Asset: "repo", Scanner: "semgrep", LastScan: now.Add(-time.Hour)},
			{Asset: "repo", Scanner: "gitleaks", LastScan: now.Add(-2 * time.Hour)},
			{Asset: "repo", Scanner: "generic:acme", LastScan: now.Add(-3 * time.Hour)},
		},
		OpenByCategory: map[string]map[string]int{"sast": {"high": 2}, "secrets": {"critical": 1}, "license": {"low": 1}},
	}
	rows := scanCoverage(d, map[string][]string{"generic:acme": {"dast"}})
	want := []string{"sast", "sca", "secret", "iac", "container", "dast", "cspm", "license"}
	if len(rows) != len(want) {
		t.Fatalf("rows: %+v", rows)
	}
	by := map[string]CategoryCoverage{}
	for i, r := range rows {
		if r.Category != want[i] {
			t.Fatalf("order: row %d is %s, want %s", i, r.Category, want[i])
		}
		by[r.Category] = r
	}
	if s := by["secret"].Scanners; len(s) != 2 || s[0] != "gitleaks" || s[1] != "semgrep" {
		t.Errorf("secret scanners: %v", s)
	}
	if by["secret"].Open["critical"] != 1 {
		t.Errorf("the old 'secrets' category counts as secret: %v", by["secret"].Open)
	}
	if by["sca"].LastScan != nil || len(by["sca"].Scanners) != 0 {
		t.Errorf("sca was never scanned and must stay a gap: %+v", by["sca"])
	}
	if by["dast"].LastScan == nil {
		t.Error("an unclassified family counts for the categories it produced")
	}
	if !by["sast"].LastScan.Equal(now.Add(-time.Hour)) || by["sast"].Open["high"] != 2 {
		t.Errorf("sast: %+v", by["sast"])
	}
}

// D258: "none found" is a clean result only when something shows that the kind was looked for.
func TestScanCoverage_WhatIsCertain(t *testing.T) {
	now := time.Now().UTC()
	row := func(scanner, assetType string) domain.CoverageRow {
		return domain.CoverageRow{Asset: "a", AssetType: assetType, Scanner: scanner, LastScan: now}
	}
	for name, c := range map[string]struct {
		coverage []domain.CoverageRow
		produced map[string][]string
		sure     string // the kinds whose zero is a result
		maybe    string // and those whose zero is not
	}{
		"a scanner of one kind":              {[]domain.CoverageRow{row("gitleaks", "repository")}, nil, "secret", ""},
		"trivy on a repository":              {[]domain.CoverageRow{row("trivy", "repository")}, nil, "", "container iac sca secret"},
		"trivy on an image":                  {[]domain.CoverageRow{row("trivy", "image")}, nil, "container", "iac sca secret"},
		"trivy found a secret once":          {[]domain.CoverageRow{row("trivy", "repository")}, map[string][]string{"trivy": {"secret"}}, "secret", "container iac sca"},
		"under the old name":                 {[]domain.CoverageRow{row("trivy", "repository")}, map[string][]string{"trivy": {"secrets"}}, "secret", "container iac sca"},
		"recorded under the parser":          {[]domain.CoverageRow{row("cluster:trivy", "repository")}, map[string][]string{"trivy": {"sca"}}, "sca", "container iac secret"},
		"what another tool found":            {[]domain.CoverageRow{row("trivy", "repository")}, map[string][]string{"grype": {"sca"}}, "", "container iac sca secret"},
		"semgrep always reads the code":      {[]domain.CoverageRow{row("semgrep", "repository")}, nil, "sast", "secret"},
		"the linters too":                    {[]domain.CoverageRow{row("eslint", "repository"), row("actionlint", "repository")}, nil, "sast", "secret"},
		"another scanner makes it certain":   {[]domain.CoverageRow{row("trivy", "repository"), row("gitleaks", "repository")}, nil, "secret", "container iac sca"},
		"in any order":                       {[]domain.CoverageRow{row("gitleaks", "repository"), row("trivy", "repository")}, nil, "secret", "container iac sca"},
		"two names of one kind (kube-bench)": {[]domain.CoverageRow{row("kube-bench", "")}, nil, "cspm", ""},
		"nothing ran":                        {nil, nil, "", ""},
	} {
		var sure, maybe []string
		for _, r := range scanCoverage(domain.AppDetail{Coverage: c.coverage, FamilyCategories: c.produced}, nil) {
			switch {
			case r.Unconfirmed:
				maybe = append(maybe, r.Category)
			case r.LastScan != nil:
				sure = append(sure, r.Category)
			}
		}
		sort.Strings(sure)
		sort.Strings(maybe)
		if got, not := strings.Join(sure, " "), strings.Join(maybe, " "); got != c.sure || not != c.maybe {
			t.Errorf("%s: certain %q, not certain %q; want %q and %q", name, got, not, c.sure, c.maybe)
		}
	}
}

// What is open was looked for. The packages of an image are open on both rows: a vulnerable image is not a clean one.
func TestScanCoverage_AnImageWithVulnerablePackagesIsNotClean(t *testing.T) {
	d := domain.AppDetail{
		Coverage:             []domain.CoverageRow{{Asset: "img", AssetType: "image", Scanner: "trivy", LastScan: time.Now()}},
		OpenByCategory:       map[string]map[string]int{"sca": {"high": 5}, "container": {"high": 1, "low": 2}},
		OpenPackagesOnImages: map[string]int{"high": 3},
	}
	for _, r := range scanCoverage(d, nil) {
		switch r.Category {
		case "sca":
			if r.Open["high"] != 5 || r.Unconfirmed {
				t.Errorf("sca: %+v", r)
			}
		case "container":
			if r.Open["high"] != 4 || r.Open["low"] != 2 || r.Unconfirmed {
				t.Errorf("container: %+v", r)
			}
		}
	}
}
