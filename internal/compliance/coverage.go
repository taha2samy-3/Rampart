package compliance

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// KindCoverage is one kind of scan on the application page: which scanners ran it, when last, and what it
// left open (docs/16 D101). It answers what the "radar" of other ASPMs answers, which kinds of testing an
// application has and which it lacks, as a row a reader can read exactly.
type KindCoverage struct {
	Category string         `json:"category"`
	Scanners []string       `json:"scanners"`
	LastScan *time.Time     `json:"last_scan,omitempty"`
	Open     map[string]int `json:"open"`
	// Unconfirmed: something ran that can check this kind, and nothing shows that it did. Every scanner counted here also checks
	// other kinds, its report does not say which it looked for, and it never found one of this kind in this application. None found
	// is then not a clean result (docs/16 D258).
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// coverageKinds are the kinds of testing every application is read against, in a fixed order so a gap
// is always in the same place.
var coverageKinds = []string{"sast", "sca", "secret", "iac", "container", "dast", "cspm"}

// ScanCoverage folds the per-asset, per-scanner coverage into one row per category. A scanner family counts for
// the categories FamilyCategories gives it, so this page and the compliance page agree on what was
// assessed. A family Rampart does not classify (a generic upload, a parser package) counts for the categories of
// the findings it produced.
func ScanCoverage(d domain.AppDetail, findingFamilies map[string][]string) []KindCoverage {
	rows := map[string]*KindCoverage{}
	get := func(cat string) *KindCoverage {
		if rows[cat] == nil {
			rows[cat] = &KindCoverage{Category: cat, Scanners: []string{}, Open: map[string]int{}}
		}
		return rows[cat]
	}
	for _, c := range coverageKinds {
		get(c)
	}
	confirmed := map[string]bool{}
	for _, c := range d.Coverage {
		kinds := KindsOf(c.Scanner, findingFamilies)
		for _, cat := range kinds {
			r := get(cat)
			if Checks(c.Scanner, cat, kinds) || cat == "container" && isImageScan(c) || found(d.FamilyCategories, c.Scanner, cat) {
				confirmed[cat] = true
			}
			if !hasFold(r.Scanners, c.Scanner) {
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
	out := make([]KindCoverage, 0, len(rows))
	for _, c := range coverageKinds {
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

func KindsOf(scanner string, findingFamilies map[string][]string) []string {
	var out []string
	for _, c := range CategoriesOf(scanner, findingFamilies) {
		if k := kind(c); !hasFold(out, k) {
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
		if CanonicalFamily(family) != CanonicalFamily(scanner) {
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

func hasFold(xs []string, x string) bool {
	return slices.ContainsFunc(xs, func(v string) bool { return strings.EqualFold(v, x) })
}

// DeclaredCategories is what the tenant itself says a scanner family evidences, for the families Rampart's own map does not know (D102):
// a parser package declares its category, and is recorded under "mapping:<name>" for a run that found nothing and under its family for the
// findings; any other family counts for the categories of the findings it produced. fromFindings is family -> categories from the
// findings. pkgs is a store; one without packages adds nothing.
func DeclaredCategories(ctx context.Context, pkgs any, tenantID uuid.UUID, fromFindings map[string][]string) map[string][]string {
	out := map[string][]string{}
	for fam, cats := range fromFindings {
		out[fam] = cats
	}
	ip, ok := pkgs.(domain.IntegrationPackages)
	if !ok {
		return out
	}
	list, err := ip.ListIntegrationPackages(ctx, tenantID)
	if err != nil {
		slog.WarnContext(ctx, "listing integration packages failed; coverage uses finding families only", "tenant", tenantID, "err", err)
		return out
	}
	for _, p := range list {
		if p.Kind != "parser" || p.Error != "" {
			continue
		}
		var spec struct {
			Family   string `json:"family"`
			Category string `json:"category"`
		}
		if json.Unmarshal(p.Spec, &spec) != nil || spec.Category == "" {
			continue
		}
		out["mapping:"+p.Name] = []string{spec.Category}
		if spec.Family != "" {
			// A copy: the list may be the caller's.
			if !slices.Contains(out[spec.Family], spec.Category) {
				out[spec.Family] = append(slices.Clone(out[spec.Family]), spec.Category)
			}
		}
	}
	return out
}

// needs are the kinds of testing that an asset of a type should have. No standard gives this list: it is what can go wrong in such a thing
// and what a scanner can see of it. The other types need some scan, whatever its kind.
var needs = map[domain.AssetType][]string{
	domain.AssetRepository: {"sast", "sca", "secret"}, domain.AssetBranch: {"sast", "sca", "secret"}, domain.AssetImage: {"container"},
	domain.AssetURL: {"dast"}, domain.AssetCloudResource: {"cspm"}, domain.AssetSBOMProject: {"sca"},
}

// Untested says what an asset lacks: the kinds of testing that no scan of these families did. ok is true when it lacks nothing. An asset of
// a type that needs no certain kind lacks nothing as soon as anything scanned it, and has no list otherwise.
func Untested(asset domain.AssetType, families []string, declared map[string][]string) (missing []string, ok bool) {
	want, known := needs[asset]
	if !known {
		return nil, len(families) > 0
	}
	had := map[string]bool{}
	for _, f := range families {
		for _, k := range KindsOf(f, declared) {
			had[k] = true
		}
	}
	// Whatever looked at an image looked at a container image, also when all it reads is the packages.
	if asset == domain.AssetImage && had["sca"] {
		had["container"] = true
	}
	for _, k := range want {
		if !had[k] {
			missing = append(missing, k)
		}
	}
	return missing, len(missing) == 0
}

// UntestedDetailed distinguishes confirmed scan coverage from possible coverage offered by
// multi-purpose scanners whose runs cannot confirm every category they support.
func UntestedDetailed(asset domain.AssetType, families []string, declared map[string][]string) (missing []string, unconfirmed []string, ok bool) {
	want, known := needs[asset]
	if !known {
		return nil, nil, len(families) > 0
	}
	confirmed := map[string]bool{}
	possible := map[string]bool{}
	for _, f := range families {
		kinds := KindsOf(f, declared)
		for _, k := range kinds {
			possible[k] = true
			if Checks(f, k, kinds) {
				confirmed[k] = true
			}
		}
	}
	if asset == domain.AssetImage && confirmed["sca"] {
		confirmed["container"] = true
	}
	if asset == domain.AssetImage && possible["sca"] {
		possible["container"] = true
	}
	for _, k := range want {
		switch {
		case confirmed[k]:
		case possible[k]:
			unconfirmed = append(unconfirmed, k)
		default:
			missing = append(missing, k)
		}
	}
	return missing, unconfirmed, len(missing) == 0 && len(unconfirmed) == 0
}
