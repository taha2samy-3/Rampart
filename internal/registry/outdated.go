package registry

import (
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// osvEcosystem is the name osv-scalibr's semantic package knows each ecosystem by.
var osvEcosystem = map[string]string{
	"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "nuget": "NuGet", "rubygems": "RubyGems",
	"github": "npm", "wolfi": "Wolfi", "chainguard": "Chainguard",
}

// Outdated says how far an installed version is behind the latest one (docs/54 W3, D175): "current" when it is the
// latest or newer (a pre-release ahead of the latest stable), "major", "minor" or "patch" when both versions are
// numeric major.minor.patch and that part is behind, "behind" when it is behind otherwise (a fourth part, a
// pre-release, a Maven qualifier, an APK revision), and "" when the versions cannot be compared. The order is the ecosystem's own
// (PEP 440, Maven, NuGet, RubyGems, SemVer, Wolfi/Chainguard APK), not text order: PyPI 1.10 is after 1.9, Maven 1.0 equals 1.0.0.
func Outdated(ecosystem, installed, latest string) string {
	eco, ok := osvEcosystem[ecosystem]
	installed, latest = strings.TrimSpace(installed), strings.TrimSpace(latest)
	if !ok || installed == "" || latest == "" {
		return ""
	}
	if ecosystem == "github" {
		if IsGitSHA(installed) {
			return ""
		}
		installed = strings.TrimPrefix(installed, "v")
		latest = strings.TrimPrefix(latest, "v")
	}
	v, err := semantic.Parse(installed, eco)
	if err != nil {
		return ""
	}
	c, err := v.CompareStr(latest)
	if err != nil {
		return ""
	}
	if c >= 0 {
		return "current"
	}
	im, ok1 := triple(installed)
	lm, ok2 := triple(latest)
	if !ok1 || !ok2 {
		return "behind"
	}
	switch {
	case lm[0] > im[0]:
		return "major"
	case lm[0] == im[0] && lm[1] > im[1]:
		return "minor"
	case lm[0] == im[0] && lm[1] == im[1] && lm[2] > im[2]:
		return "patch"
	}
	return "behind"
}

// OutdatedWithRef extends Outdated for pinned GitHub Actions commit SHAs using the resolved commit/tag/compare metadata.
func OutdatedWithRef(ecosystem, installed, latest, latestCommit, resolvedTag, compareStatus string) string {
	if ecosystem == "github" && IsGitSHA(installed) {
		low := strings.ToLower(strings.TrimSpace(installed))
		if latestCommit != "" && strings.HasPrefix(strings.ToLower(latestCommit), low) {
			return "current"
		}
		// Graph status is authoritative for commit freshness (04-064): an ancestor commit bearing a higher-numbered tag is still behind.
		switch compareStatus {
		case "identical":
			return "current"
		case "behind":
			if resolvedTag != "" && latest != "" {
				if d := Outdated("github", resolvedTag, latest); d != "" && d != "current" {
					return d
				}
			}
			return "behind"
		}
		if resolvedTag != "" && latest != "" {
			if d := Outdated("github", resolvedTag, latest); d != "" {
				return d
			}
		}
		return ""
	}
	return Outdated(ecosystem, installed, latest)
}

// triple reads a plain numeric version of two or three parts (a leading v allowed); anything else is not one.
func triple(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Known is what a registry said about a package: its ecosystem and its latest version.
type Known struct{ Ecosystem, Latest string }
