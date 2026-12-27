package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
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

// PackageRegistrySpec configures a public or private package registry that is asked for the latest version of a
// package (docs/54 W2, D175), as Dependency-Track's repositories are.
type PackageRegistrySpec struct {
	Enabled            *bool  `json:"enabled,omitempty"`
	Ecosystem          string `json:"ecosystem"`
	URL                string `json:"url,omitempty"`
	CacheValidity      string `json:"cacheValidity,omitempty"`
	RateLimitPerMinute int    `json:"rateLimitPerMinute,omitempty"`
	// ResolutionOrder: registries of one ecosystem are asked in this order, lower first; the first that has the
	// package answers (Dependency-Track's resolutionOrder).
	ResolutionOrder int `json:"resolutionOrder,omitempty"`
	// Internal marks a registry of the organisation's own packages, and Packages names them (exact, or one trailing
	// *). Such a package is asked of internal registries only, so its name never reaches a public registry and a
	// public package of the same name is never taken for it (D175).
	Internal bool     `json:"internal,omitempty"`
	Packages []string `json:"packages,omitempty"`
	// CredentialsSecretRef names a Secret in the registry's namespace with keys username and password (Basic), or
	// token (Bearer); with key set, that key holds a token. PackageRegistry only (D175).
	CredentialsSecretRef SecretKeyRef `json:"credentialsSecretRef,omitempty"`
}

// HasCredentials says the spec names a Secret.
func (s PackageRegistrySpec) HasCredentials() bool {
	return strings.TrimSpace(s.CredentialsSecretRef.Name) != ""
}

// PackageRegistrySecretStorageKey is the secret_material key for one credential slot (username, password or
// token) of a namespaced PackageRegistry. The namespace is part of it: a tenant may own several namespaces.
func PackageRegistrySecretStorageKey(namespace, name, slot string) string {
	return "package-registry:" + namespace + "/" + name + ":" + slot
}

// PackageRegistryCredentialSlots are the slots a registry's credentials are stored in.
var PackageRegistryCredentialSlots = []string{"username", "password", "token"}

// IsEnabled is true unless enabled: false.
func (s PackageRegistrySpec) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// PackageRegistryEcosystems are the ecosystems a registry client is built for (internal/registry); one is added here
// with its client, never before.
var PackageRegistryEcosystems = []string{"npm", "pypi", "maven", "golang", "cargo", "nuget", "rubygems", "github", "wolfi", "chainguard"}

const maxRegistryPackages = 100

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
	case "github":
		return "https://api.github.com"
	case "wolfi":
		return "https://packages.wolfi.dev/os"
	case "chainguard":
		return "https://packages.cgr.dev/os"
	default:
		return ""
	}
}

// ParsePackageRegistrySpec validates a namespaced PackageRegistry spec, as the operator reads it: it may name a
// Secret, which the operator copies from the registry's namespace.
func ParsePackageRegistrySpec(raw []byte) (PackageRegistrySpec, error) {
	return parsePackageRegistrySpec(raw, "")
}

// ParseClusterPackageRegistrySpec validates a ClusterPackageRegistry: a cluster resource has no namespace to read a
// Secret from, so credentials are refused, as on every cluster resource (analyzer_spec.go, tracker_spec.go). A
// private registry with a password is a PackageRegistry in the tenant's namespace (D175).
func ParseClusterPackageRegistrySpec(raw []byte) (PackageRegistrySpec, error) {
	return parsePackageRegistrySpec(raw, "credentialsSecretRef is not accepted on a ClusterPackageRegistry: a cluster resource has no namespace to read a Secret from; declare a PackageRegistry in the tenant's namespace")
}

// ParseAppliedPackageRegistrySpec validates a PackageRegistry sent by `rampart apply`, which cannot read Secrets, so
// a registry that needs one would be called without it.
func ParseAppliedPackageRegistrySpec(raw []byte) (PackageRegistrySpec, error) {
	return parsePackageRegistrySpec(raw, "credentialsSecretRef needs the operator, which reads the Secret; rampart apply cannot read Secrets")
}

func parsePackageRegistrySpec(raw []byte, refuseCredentials string) (PackageRegistrySpec, error) {
	var s PackageRegistrySpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("spec is not a valid package registry spec: %w", err)
	}
	s.Ecosystem = strings.ToLower(strings.TrimSpace(s.Ecosystem))
	if !slices.Contains(PackageRegistryEcosystems, s.Ecosystem) {
		return s, fmt.Errorf("ecosystem %q is not one of %s", s.Ecosystem, strings.Join(PackageRegistryEcosystems, ", "))
	}
	if strings.TrimSpace(s.URL) != "" {
		u, err := url.Parse(strings.TrimSpace(s.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return s, fmt.Errorf("url %q must be a valid http or https URL", s.URL)
		}
		if u.User != nil {
			return s, fmt.Errorf("url must not carry a user or password; use credentialsSecretRef")
		}
		s.URL = strings.TrimRight(u.String(), "/")
	} else if s.Internal {
		return s, fmt.Errorf("an internal registry needs its url: the public default is not the organisation's registry")
	} else {
		s.URL = DefaultRegistryURL(s.Ecosystem)
	}
	if s.HasCredentials() {
		if refuseCredentials != "" {
			return s, errors.New(refuseCredentials)
		}
		if !strings.HasPrefix(s.URL, "https://") {
			return s, fmt.Errorf("credentials are sent only over https; url %q is not https", s.URL)
		}
	}
	if s.Internal && len(s.Packages) == 0 {
		return s, fmt.Errorf("an internal registry names the packages it owns in packages (for example \"@acme/*\" or \"com.acme:*\")")
	}
	if !s.Internal && len(s.Packages) > 0 {
		return s, fmt.Errorf("packages is for an internal registry: set internal: true, or remove packages")
	}
	if len(s.Packages) > maxRegistryPackages {
		return s, fmt.Errorf("packages has %d entries; at most %d, use a trailing * for a family", len(s.Packages), maxRegistryPackages)
	}
	for i, p := range s.Packages {
		p = strings.TrimSpace(p)
		switch {
		case p == "" || p == "*":
			return s, fmt.Errorf("packages %q: name the packages; a bare * would make every package internal", p)
		case strings.ContainsAny(p, " \t"):
			return s, fmt.Errorf("packages %q: no spaces", p)
		case strings.Contains(strings.TrimSuffix(p, "*"), "*"):
			return s, fmt.Errorf("packages %q: * is allowed only at the end", p)
		}
		s.Packages[i] = p
	}
	if s.ResolutionOrder < 0 {
		return s, fmt.Errorf("resolutionOrder must be >= 0, got %d", s.ResolutionOrder)
	}
	if s.CacheValidity != "" {
		d, err := time.ParseDuration(s.CacheValidity)
		if err != nil || d < time.Hour || d > 30*24*time.Hour {
			return s, fmt.Errorf("cacheValidity %q must be a duration between 1h and 720h (e.g. 24h)", s.CacheValidity)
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
