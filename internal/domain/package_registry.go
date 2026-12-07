package domain

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// PackageRegistryKind is the policy kind for PackageRegistry and ClusterPackageRegistry (docs/54 W2, D161).
const PackageRegistryKind = "package_registry"

// StoredPolicyObject is a generic stored policy row returned by ListPoliciesByKind.
type StoredPolicyObject struct {
	Origin    string
	Namespace string
	Name      string
	Spec      json.RawMessage
	InForce   bool
	Error     string
	UpdatedAt time.Time
}

// PackageRegistrySpec configures an upstream or private package registry for metadata and outdated checks.
type PackageRegistrySpec struct {
	Enabled              *bool        `json:"enabled,omitempty"`
	Ecosystem            string       `json:"ecosystem"`
	URL                  string       `json:"url,omitempty"`
	CacheValidity        string       `json:"cacheValidity,omitempty"`
	RateLimitPerMinute   int          `json:"rateLimitPerMinute,omitempty"`
	CredentialsSecretRef SecretKeyRef `json:"credentialsSecretRef,omitempty"`
}

// DefaultRegistryURL returns the official public registry URL for an ecosystem when spec.url is omitted.
func DefaultRegistryURL(ecosystem string) string {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm":
		return "https://registry.npmjs.org"
	case "pypi":
		return "https://pypi.org"
	case "maven":
		return "https://repo1.maven.org/maven2"
	case "golang", "go":
		return "https://proxy.golang.org"
	case "cargo":
		return "https://crates.io"
	case "nuget":
		return "https://api.nuget.org/v3-flatcontainer"
	case "rubygems":
		return "https://rubygems.org"
	default:
		return ""
	}
}

// ParsePackageRegistrySpec validates a PackageRegistry or ClusterPackageRegistry spec.
func ParsePackageRegistrySpec(raw []byte) (PackageRegistrySpec, error) {
	var s PackageRegistrySpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("spec is not a valid package registry spec: %w", err)
	}
	s.Ecosystem = strings.ToLower(strings.TrimSpace(s.Ecosystem))
	if DefaultRegistryURL(s.Ecosystem) == "" {
		return s, fmt.Errorf("ecosystem %q is not valid (use npm, pypi, maven, golang, cargo, nuget, or rubygems)", s.Ecosystem)
	}
	if strings.TrimSpace(s.URL) != "" {
		u, err := url.Parse(strings.TrimSpace(s.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return s, fmt.Errorf("url %q must be a valid http or https URL", s.URL)
		}
		s.URL = strings.TrimRight(u.String(), "/")
	} else {
		s.URL = DefaultRegistryURL(s.Ecosystem)
	}
	if s.CacheValidity != "" {
		d, err := time.ParseDuration(s.CacheValidity)
		if err != nil || d <= 0 {
			return s, fmt.Errorf("cacheValidity %q must be a positive duration (e.g. 24h)", s.CacheValidity)
		}
	} else {
		s.CacheValidity = "24h"
	}
	if s.RateLimitPerMinute < 0 {
		return s, fmt.Errorf("rateLimitPerMinute must be >= 0, got %d", s.RateLimitPerMinute)
	}
	if s.RateLimitPerMinute == 0 {
		s.RateLimitPerMinute = 60
	}
	return s, nil
}

// PackageMetadata holds cached latest-version metadata for a package (docs/54 W2/W3).
type PackageMetadata struct {
	Ecosystem      string     `json:"ecosystem"`
	PackageName    string     `json:"package_name"`
	LatestVersion  string     `json:"latest_version,omitempty"`
	PublishedAt    *time.Time `json:"published_at,omitempty"`
	FetchedAt      time.Time  `json:"fetched_at"`
	SourceRegistry string     `json:"source_registry,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// OutdatedDistance classifies how far behind current is from latest: "current", "patch", "minor", "major", or "unknown".
func OutdatedDistance(current, latest string) string {
	cMaj, cMin, cPat, okC := parseSemverTriple(current)
	lMaj, lMin, lPat, okL := parseSemverTriple(latest)
	if !okC || !okL {
		if current != "" && latest != "" && current == latest {
			return "current"
		}
		return "unknown"
	}
	switch {
	case lMaj > cMaj:
		return "major"
	case lMaj == cMaj && lMin > cMin:
		return "minor"
	case lMaj == cMaj && lMin == cMin && lPat > cPat:
		return "patch"
	default:
		return "current"
	}
}

func parseSemverTriple(v string) (int, int, int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat := 0
	var err3 error
	if len(parts) == 3 {
		pat, err3 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}
