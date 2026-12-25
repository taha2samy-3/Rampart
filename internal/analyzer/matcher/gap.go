package matcher

import (
	"strings"

	"github.com/package-url/packageurl-go"

	"rampart/internal/domain"
)

// Why the matcher cannot say anything about a package (D259). A package that it finds nothing for is only then without known
// vulnerabilities when there is none of these.
const (
	GapNoData      = "no_data"     // the advisories of its ecosystem, or of its release of a distribution, are not loaded
	GapNoRelease   = "no_release"  // its package URL does not name the release of the distribution
	GapNoVersion   = "no_version"  // the SBOM gives no version
	GapUnsupported = "unsupported" // no advisory can name it: no package URL, or a type or distribution that the matcher does not know
)

// Gap is why a package was not compared. Ecosystem is what is missing, as OSV names it, and Release the release of it.
type Gap struct {
	Reason    string `json:"reason"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Release   string `json:"release,omitempty"`
}

// ecosystemOf is OSV's ecosystem for each type of package URL that its advisories carry. GitHub Actions is not here: its
// advisories have no package URL, so none is found by one.
var ecosystemOf = map[string]string{
	"golang": "Go", "npm": "npm", "pypi": "PyPI", "maven": "Maven", "cargo": "crates.io", "nuget": "NuGet", "composer": "Packagist",
	"gem": "RubyGems", "hex": "Hex", "pub": "Pub", "swift": "SwiftURL", "cran": "CRAN", "bitnami": "Bitnami", "hackage": "Hackage",
	"julia": "Julia", "opam": "opam",
}

// Loaded is the ecosystems that there are advisories of: for a distribution, the releases of each.
type Loaded map[string][]string

// NewLoaded reads ecosystems as OSV writes them: npm, Debian:12, Red Hat:enterprise_linux:9::baseos.
func NewLoaded(ecosystems []string) Loaded {
	l := Loaded{}
	for _, e := range ecosystems {
		name, release, _ := strings.Cut(e, ":")
		l[name] = append(l[name], release)
	}
	return l
}

// GapOf says why the matcher does not compare a package with the advisories that are loaded; nil when it does.
func (l Loaded) GapOf(c domain.SBOMComponent) *Gap {
	p, err := packageurl.FromString(strings.TrimSpace(c.Purl))
	if err != nil {
		return &Gap{Reason: GapUnsupported}
	}
	ecosystem, release := ecosystemOf[p.Type], ""
	if p.Type == "deb" || p.Type == "apk" || p.Type == "rpm" {
		family := distroFamilies[p.Type+"/"+strings.ToLower(p.Namespace)]
		if family == nil {
			return &Gap{Reason: GapUnsupported}
		}
		ecosystem = family.ecosystem
		if family.release != nil && len(l[ecosystem]) > 0 {
			if release = releaseOf(p.Qualifiers.Map()["distro"]); release == "" {
				return &Gap{Reason: GapNoRelease, Ecosystem: ecosystem}
			}
			if !l.has(family, release) {
				return &Gap{Reason: GapNoData, Ecosystem: ecosystem, Release: release}
			}
		}
	}
	switch {
	case ecosystem == "":
		return &Gap{Reason: GapUnsupported}
	case len(l[ecosystem]) == 0:
		return &Gap{Reason: GapNoData, Ecosystem: ecosystem}
	case c.Version == "":
		return &Gap{Reason: GapNoVersion}
	}
	return nil
}

func (l Loaded) has(family *distroFamily, release string) bool {
	for _, r := range l[family.ecosystem] {
		if family.release(r, release) {
			return true
		}
	}
	return false
}
