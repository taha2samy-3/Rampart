package query

import (
	"sort"
	"strings"
	"time"

	"rampart/internal/compliance"
	"rampart/internal/domain"
)

// CategoryCoverage is one kind of scan on the application page: which scanners ran it, when last, and what it
// left open (docs/16 D101). It answers what the "radar" of other ASPMs answers, which kinds of testing an
// application has and which it lacks, as a row a reader can read exactly.
type CategoryCoverage struct {
	Category string         `json:"category"`
	Scanners []string       `json:"scanners"`
	LastScan *time.Time     `json:"last_scan,omitempty"`
	Open     map[string]int `json:"open"`
	// Unconfirmed: something ran that can check this kind, and nothing shows that it did. Every scanner counted here also checks
	// other kinds, its report does not say which it looked for, and it never found one of this kind in this application. None found
	// is then not a clean result (docs/16 D258).
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// coverageCategories are the kinds of testing every application is read against, in a fixed order so a gap
// is always in the same place.
var coverageCategories = []string{"sast", "sca", "secret", "iac", "container", "dast", "cspm"}

// scanCoverage folds the per-asset, per-scanner coverage into one row per category. A scanner family counts for
// the categories compliance.FamilyCategories gives it, so this page and the compliance page agree on what was
// assessed. A family Rampart does not classify (a generic upload, a parser package) counts for the categories of
// the findings it produced.
func scanCoverage(d domain.AppDetail, findingFamilies map[string][]string) []CategoryCoverage {
	rows := map[string]*CategoryCoverage{}
	get := func(cat string) *CategoryCoverage {
		if rows[cat] == nil {
			rows[cat] = &CategoryCoverage{Category: cat, Scanners: []string{}, Open: map[string]int{}}
		}
		return rows[cat]
	}
	for _, c := range coverageCategories {
		get(c)
	}
	confirmed := map[string]bool{}
	for _, c := range d.Coverage {
		kinds := kindsOf(c.Scanner, findingFamilies)
		for _, cat := range kinds {
			r := get(cat)
			if compliance.Checks(c.Scanner, cat, kinds) || cat == "container" && isImageScan(c) || found(d.FamilyCategories, c.Scanner, cat) {
				confirmed[cat] = true
			}
			if !containsStr(r.Scanners, c.Scanner) {
				r.Scanners = append(r.Scanners, c.Scanner)
			}
			if t := c.LastScan; r.LastScan == nil || t.After(*r.LastScan) {
				r.LastScan = &t
			}
		}
	}
	for cat, bands := range d.OpenByCategory {
		r := get(kind(cat))
		for b, n := range bands {
			r.Open[b] += n
		}
	}
	// The packages of an image are dependencies, and they are what a scan of the image found. Counted on one row only, a
	// vulnerable image would be called clean.
	for b, n := range d.OpenPackagesOnImages {
		get("container").Open[b] += n
	}
	for cat, r := range rows {
		r.Unconfirmed = r.LastScan != nil && len(r.Open) == 0 && !confirmed[cat]
	}
	out := make([]CategoryCoverage, 0, len(rows))
	for _, c := range coverageCategories {
		sort.Strings(rows[c].Scanners)
		out = append(out, *rows[c])
		delete(rows, c)
	}
	var rest []string
	for c := range rows {
		rest = append(rest, c)
	}
	sort.Strings(rest)
	for _, c := range rest { // license, supply chain…: shown only when something produced them
		if rows[c].LastScan != nil || len(rows[c].Open) > 0 {
			sort.Strings(rows[c].Scanners)
			out = append(out, *rows[c])
		}
	}
	return out
}

// kind is the row of a category: the old name of secrets, and a benchmark of a cluster or a cloud.
func kind(category string) string {
	switch category {
	case "secrets":
		return "secret"
	case "compliance":
		return "cspm"
	}
	return category
}

func kindsOf(scanner string, findingFamilies map[string][]string) []string {
	var out []string
	for _, c := range compliance.CategoriesOf(scanner, findingFamilies) {
		if k := kind(c); !containsStr(out, k) {
			out = append(out, k)
		}
	}
	return out
}

func isImageScan(c domain.CoverageRow) bool {
	return c.AssetType == string(domain.AssetImage) || c.Scanner == "gitlab-container-scanning"
}

// found says whether a scanner ever reported a finding of a kind here, open or not. A clean report can be recorded under the
// parser's id and a finding under the tool's name, so both are compared as the tool.
func found(produced map[string][]string, scanner, category string) bool {
	for family, cats := range produced {
		if compliance.CanonicalFamily(family) != compliance.CanonicalFamily(scanner) {
			continue
		}
		for _, c := range cats {
			if kind(c) == category {
				return true
			}
		}
	}
	return false
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
