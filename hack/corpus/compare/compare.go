// Package compare says how the built-in matcher does against other scanners on the same SBOM (docs/16 D216).
//
// Each scanner gives pairs of a package and a vulnerability. The pairs that at least two of the other scanners agree on are the
// reference: the matcher's recall is the share of them that it finds too. The matcher reads OSV only, so a pair that OSV has no record
// of is counted apart: it is a gap of the source. A pair that one scanner alone reports is listed, not counted,
// because nothing says who is right.
package compare

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/package-url/packageurl-go"
)

// Hit is a vulnerability that a scanner reports on a package. IDs mean the same vulnerability.
type Hit struct {
	Purl          string
	Name, Version string // for a scanner that gives no package URL
	Type          string // the type of the package URL, with Name
	IDs           []string
}

// Pair is a package and a vulnerability, named the same whichever scanner reported them.
type Pair struct{ Package, Vulnerability string }

func (p Pair) compare(q Pair) int {
	return cmp.Or(strings.Compare(p.Package, q.Package), strings.Compare(p.Vulnerability, q.Vulnerability))
}

// Supported are the types of package URL that the matcher has advisories for.
var Supported = []string{"deb", "apk", "rpm", "golang", "npm", "pypi", "maven", "cargo", "nuget", "composer", "gem"}

// Index knows the packages of one SBOM. The packages of a distribution that are built from one source are one package here: some
// scanners report on the source and others on each installed package.
type Index struct{ groups map[string]string }

func key(typ, name, version string) string {
	name = strings.ToLower(name)
	if typ == "pypi" {
		name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	}
	if typ == "golang" {
		version = strings.TrimPrefix(strings.TrimPrefix(version, "go"), "v")
	}
	return typ + "/" + name + "@" + version
}

func isDistro(typ string) bool { return typ == "deb" || typ == "apk" || typ == "rpm" }

// fullName is the namespace and the name as a scanner that gives no package URL writes them.
func fullName(p packageurl.PackageURL) string {
	switch {
	case p.Namespace == "" || isDistro(p.Type):
		return p.Name
	case p.Type == "maven":
		return p.Namespace + ":" + p.Name
	}
	return p.Namespace + "/" + p.Name
}

// noEpoch leaves the epoch out: some scanners write it in the version, others beside it or not at all.
func noEpoch(version string) string {
	if e, rest, ok := strings.Cut(version, ":"); ok && regexp.MustCompile(`^\d+$`).MatchString(e) {
		return rest
	}
	return version
}

var srpm = regexp.MustCompile(`^(.+)-[^-]+-[^-]+\.src\.rpm$`)

// NewIndex reads the package URLs of the components.
func NewIndex(purls []string) *Index {
	ix := &Index{groups: map[string]string{}}
	for _, raw := range purls {
		p, err := packageurl.FromString(raw)
		if err != nil {
			continue
		}
		version := p.Version
		group := key(p.Type, fullName(p), version)
		if isDistro(p.Type) {
			version = noEpoch(version)
			source, sourceVersion, _ := strings.Cut(p.Qualifiers.Map()["upstream"], "@")
			if m := srpm.FindStringSubmatch(source); m != nil {
				source = m[1]
			}
			if source == "" {
				source = p.Name
			}
			group = p.Type + "/" + source
			ix.groups[key(p.Type, source, version)] = group
			if sourceVersion != "" {
				ix.groups[key(p.Type, source, noEpoch(sourceVersion))] = group
			}
			ix.groups[p.Type+"/"+strings.ToLower(p.Name)] = group // the version may be written in a way of its own
			if _, taken := ix.groups[p.Type+"/"+strings.ToLower(source)]; !taken {
				ix.groups[p.Type+"/"+strings.ToLower(source)] = group
			}
		}
		ix.groups[key(p.Type, fullName(p), version)] = group
	}
	return ix
}

// Package names the package of a hit; false when the SBOM does not have it.
func (ix *Index) Package(h Hit) (string, bool) {
	typ, name, version := h.Type, h.Name, h.Version
	if p, err := packageurl.FromString(h.Purl); err == nil && h.Purl != "" {
		typ, name, version = p.Type, fullName(p), p.Version
	}
	if isDistro(typ) {
		version = noEpoch(version)
	}
	if g, ok := ix.groups[key(typ, name, version)]; ok {
		return g, true
	}
	if isDistro(typ) {
		g, ok := ix.groups[typ+"/"+strings.ToLower(name)]
		return g, ok
	}
	return "", false
}

var (
	distroCVE = regexp.MustCompile(`^[A-Z]+-(CVE-\d{4}-\d+)$`)                  // DEBIAN-CVE-2024-1, ALPINE-CVE-..., UBUNTU-CVE-...
	oneFlaw   = regexp.MustCompile(`^(CVE|GHSA|PYSEC|GO|RUSTSEC|MAL|OSV)-\S+$`) // ids that mean one vulnerability; RHSA, USN and DSA may mean many
)

// names are the ids of a hit that mean the vulnerability itself, in one spelling. An id of another kind is kept only when it is alone.
func names(ids []string) []string {
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if up := strings.ToUpper(id); !strings.HasPrefix(up, "GHSA-") {
			id = up
		} else {
			id = "GHSA-" + strings.ToLower(id[len("GHSA-"):])
		}
		if m := distroCVE.FindStringSubmatch(id); m != nil {
			id = m[1]
		}
		if oneFlaw.MatchString(id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	if len(out) == 0 && len(ids) > 0 {
		return []string{strings.TrimSpace(ids[0])}
	}
	return out
}

// Aliases joins the ids that any scanner says are one vulnerability.
// Distinct canonical CVEs are never unioned together, even indirectly via a shared advisory ID.
type Aliases struct{ parent map[string]string }

func (a *Aliases) root(id string) string {
	for a.parent[id] != "" && a.parent[id] != id {
		id = a.parent[id]
	}
	return id
}

// better: a CVE before anything else, then the smaller id.
func better(x, y string) bool {
	cx, cy := strings.HasPrefix(x, "CVE-"), strings.HasPrefix(y, "CVE-")
	if cx != cy {
		return cx
	}
	return x < y
}

// Add says that the ids are one vulnerability. Multi-CVE advisories (more than one distinct CVE in ids)
// are not treated as alias equivalences so one CVE can never absorb credit for another.
func (a *Aliases) Add(ids []string) {
	if a.parent == nil {
		a.parent = map[string]string{}
	}
	ids = names(ids)
	if len(ids) < 2 {
		return
	}
	var cves []string
	for _, id := range ids {
		if strings.HasPrefix(id, "CVE-") && !slices.Contains(cves, id) {
			cves = append(cves, id)
		}
	}
	if len(cves) > 1 {
		return
	}
	for _, id := range ids[1:] {
		x, y := a.root(ids[0]), a.root(id)
		if x == y {
			continue
		}
		if strings.HasPrefix(x, "CVE-") && strings.HasPrefix(y, "CVE-") {
			// Never merge two distinct canonical CVEs through a shared advisory alias.
			continue
		}
		if better(y, x) {
			x, y = y, x
		}
		a.parent[y] = x
	}
}

// Name is the one name of the vulnerability.
func (a *Aliases) Name(ids []string) string {
	ns := a.Names(ids)
	if len(ns) == 0 {
		return ""
	}
	return ns[0]
}

// Names returns the distinct canonical vulnerability names represented by a hit.
// If a hit names one or more CVEs, those CVEs are emitted distinctly (advisory IDs are not merged over them).
func (a *Aliases) Names(ids []string) []string {
	raw := names(ids)
	if len(raw) == 0 {
		return nil
	}
	var cves []string
	for _, id := range raw {
		r := a.root(id)
		if strings.HasPrefix(r, "CVE-") && !slices.Contains(cves, r) {
			cves = append(cves, r)
		}
	}
	if len(cves) > 0 {
		sort.Strings(cves)
		return cves
	}
	var out []string
	for _, id := range raw {
		r := a.root(id)
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

// Row is the outcome for one SBOM and one type of package.
type Row struct {
	SBOM, Type string
	Agreed     int            // pairs that at least two of the other scanners report
	Found      int            // of those, the ones the matcher reports
	Ours       int            // all pairs of the matcher
	Alone      []Pair         // pairs that only the matcher reports: a wrong report would be here
	Tools      map[string]int // all pairs of each scanner
	NoRecord   int            // of the missed pairs, those that the matcher's source has no record of (MarkGaps)
	Missed     []Miss
}

// Miss is an agreed pair that the matcher does not report.
type Miss struct {
	Pair
	By       []string // the scanners that do
	NoRecord bool     // the matcher's source has no record of it
}

// MarkGaps asks, for each missed pair, whether the matcher's source has a record of it for that package and release.
func (r *Row) MarkGaps(hasRecord func(Pair) bool) {
	r.NoRecord = 0
	for i := range r.Missed {
		if r.Missed[i].NoRecord = !hasRecord(r.Missed[i].Pair); r.Missed[i].NoRecord {
			r.NoRecord++
		}
	}
}

// Recall is the share of the agreed pairs that the matcher finds; 1 when nothing was agreed.
func (r Row) Recall() float64 { return share(r.Found, r.Agreed) }

// RecallOnRecord is the same without the pairs that the source has no record of: what the matcher itself is answerable for.
func (r Row) RecallOnRecord() float64 { return share(r.Found, r.Agreed-r.NoRecord) }

func share(part, all int) float64 {
	if all <= 0 {
		return 1
	}
	return float64(part) / float64(all)
}

// Names are the names that a package of the reference goes by in the SBOM, in small letters: of its source and of what is installed.
func (ix *Index) Names(pkg string) []string {
	out := []string{}
	for k, group := range ix.groups {
		if group != pkg {
			continue
		}
		_, name, _ := strings.Cut(k, "/")
		if i := strings.LastIndexByte(name, '@'); i > 0 {
			name = name[:i]
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Compare gives a row for each supported type of package in the SBOM. unplaced counts, for each scanner, the hits on a package that the
// SBOM does not list: they mean that the comparison itself misses something.
func Compare(sbom string, ix *Index, ours []Hit, tools map[string][]Hit) (rows []Row, unplaced map[string]int) {
	al := &Aliases{}
	unplaced = map[string]int{}
	for _, h := range ours {
		al.Add(h.IDs)
	}
	for _, hits := range tools {
		for _, h := range hits {
			al.Add(h.IDs)
		}
	}
	pairs := func(tool string, hits []Hit) map[Pair]bool {
		out := map[Pair]bool{}
		for _, h := range hits {
			pkg, ok := ix.Package(h)
			if !ok {
				unplaced[tool]++
				continue
			}
			for _, v := range al.Names(h.IDs) {
				out[Pair{pkg, v}] = true
			}
		}
		return out
	}
	by := map[Pair][]string{}
	names := make([]string, 0, len(tools))
	for t := range tools {
		names = append(names, t)
	}
	sort.Strings(names)
	byType := map[string]*Row{}
	row := func(p Pair) *Row {
		typ, _, _ := strings.Cut(p.Package, "/")
		if byType[typ] == nil {
			byType[typ] = &Row{SBOM: sbom, Type: typ, Tools: map[string]int{}}
		}
		return byType[typ]
	}
	for _, t := range names {
		for p := range pairs(t, tools[t]) {
			by[p] = append(by[p], t)
			row(p).Tools[t]++
		}
	}
	mine := pairs("matcher", ours)
	for p := range mine {
		row(p).Ours++
		if len(by[p]) == 0 {
			row(p).Alone = append(row(p).Alone, p)
		}
	}
	for p, who := range by {
		if len(who) < 2 {
			continue
		}
		r := row(p)
		r.Agreed++
		if mine[p] {
			r.Found++
		} else {
			r.Missed = append(r.Missed, Miss{Pair: p, By: who})
		}
	}
	for typ, r := range byType {
		if !slices.Contains(Supported, typ) {
			continue
		}
		slices.SortFunc(r.Missed, func(a, b Miss) int { return a.compare(b.Pair) })
		slices.SortFunc(r.Alone, Pair.compare)
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Type < rows[j].Type })
	return rows, unplaced
}

// ReadGrype reads `grype -o json`.
func ReadGrype(r io.Reader) ([]Hit, error) {
	var doc struct {
		Matches []struct {
			Vulnerability struct {
				ID string `json:"id"`
			} `json:"vulnerability"`
			Related []struct {
				ID string `json:"id"`
			} `json:"relatedVulnerabilities"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Purl    string `json:"purl"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("grype: %w", err)
	}
	if doc.Matches == nil {
		return nil, fmt.Errorf("grype: the document has no matches list")
	}
	out := []Hit{}
	for _, m := range doc.Matches {
		h := Hit{Purl: m.Artifact.Purl, Name: m.Artifact.Name, Version: m.Artifact.Version, IDs: []string{m.Vulnerability.ID}}
		for _, rel := range m.Related {
			h.IDs = append(h.IDs, rel.ID)
		}
		out = append(out, h)
	}
	return out, nil
}

// ReadTrivy reads `trivy sbom --format json`. The vendor's ids of a vulnerability are left out: one of them may cover many.
func ReadTrivy(r io.Reader) ([]Hit, error) {
	var doc struct {
		SchemaVersion int
		Results       []struct {
			Vulnerabilities []struct {
				VulnerabilityID, PkgName, InstalledVersion string
				PkgIdentifier                              struct{ PURL string }
			}
		}
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("trivy: %w", err)
	}
	if doc.SchemaVersion == 0 {
		return nil, fmt.Errorf("trivy: the document has no SchemaVersion")
	}
	out := []Hit{}
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			out = append(out, Hit{Purl: v.PkgIdentifier.PURL, Name: v.PkgName, Version: v.InstalledVersion, IDs: []string{v.VulnerabilityID}})
		}
	}
	return out, nil
}

var osvTypes = map[string]string{"debian": "deb", "ubuntu": "deb", "alpine": "apk", "wolfi": "apk", "chainguard": "apk", "rocky linux": "rpm", "almalinux": "rpm",
	"red hat": "rpm", "go": "golang", "npm": "npm", "pypi": "pypi", "maven": "maven", "crates.io": "cargo", "nuget": "nuget", "packagist": "composer", "rubygems": "gem"}

// ReadOSVScanner reads `osv-scanner --format json`. A distribution's advisory about several CVEs is a hit for each. Ubuntu says
// which of them concern each release (cves_map); the others are not hits.
func ReadOSVScanner(r io.Reader) ([]Hit, error) {
	var doc struct {
		Results *[]struct {
			Packages []struct {
				Package struct {
					Name, Version, Ecosystem, Purl string
				} `json:"package"`
				Vulnerabilities []struct {
					ID       string   `json:"id"`
					Aliases  []string `json:"aliases"`
					Upstream []string `json:"upstream"`
					Affected []struct {
						Package struct {
							Ecosystem string `json:"ecosystem"`
						} `json:"package"`
						Extra json.RawMessage `json:"database_specific"`
					} `json:"affected"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("osv-scanner: %w", err)
	}
	if doc.Results == nil {
		return nil, fmt.Errorf("osv-scanner: the document has no results list")
	}
	out := []Hit{}
	for _, res := range *doc.Results {
		for _, p := range res.Packages {
			eco, _, _ := strings.Cut(strings.ToLower(p.Package.Ecosystem), ":")
			base := Hit{Purl: p.Package.Purl, Name: p.Package.Name, Version: p.Package.Version, Type: osvTypes[eco]}
			for _, v := range p.Vulnerabilities {
				var about []string
				ofRelease := map[string]bool{}
				for _, a := range v.Affected {
					var extra struct {
						Map struct {
							CVEs []struct{ ID string }
						} `json:"cves_map"`
					}
					if a.Package.Ecosystem == p.Package.Ecosystem && json.Unmarshal(a.Extra, &extra) == nil {
						for _, c := range extra.Map.CVEs {
							ofRelease[c.ID] = true
						}
					}
				}
				for _, u := range v.Upstream {
					if strings.HasPrefix(u, "CVE-") && (len(ofRelease) == 0 || ofRelease[u]) {
						about = append(about, u)
					}
				}
				h := base
				h.IDs = append([]string{v.ID}, v.Aliases...)
				if len(about) == 0 {
					out = append(out, h)
				}
				for _, cve := range about {
					h.IDs = []string{cve}
					out = append(out, h)
				}
			}
		}
	}
	return out, nil
}
