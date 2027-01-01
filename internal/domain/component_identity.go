package domain

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/package-url/packageurl-go"
)

// SBOMReaderContract is the version of the event lines an SBOM reader writes (internal/sbom/host.go). Version 2 adds the
// optional identity keys of a component line (docs/54 W7, D160): cpe, supplier, authors, publisher, copyright,
// component_type and external_refs. Every key is optional: a reader of version 1 still works and its components carry
// none of them. The host never fills one in.
const SBOMReaderContract = 2

// ExternalRef is one external reference of a component: a VCS, a website, an advisory list (CycloneDX
// externalReferences, SPDX externalRefs and homepage).
type ExternalRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Limits on what a reader may put in the identity of one component. A longer value is cut, a reference past the count
// is dropped: an SBOM is data from outside, and these columns are shown in the UI.
const (
	maxIdentityText   = 1024
	maxComponentRefs  = 50
	maxComponentAuths = 20
)

// componentTypes are the CycloneDX 1.6 component types (bom-1.6.schema.json, component.type).
var componentTypes = map[string]bool{
	"application": true, "framework": true, "library": true, "container": true, "platform": true,
	"operating-system": true, "device": true, "device-driver": true, "firmware": true, "file": true,
	"machine-learning-model": true, "data": true, "cryptographic-asset": true,
}

// ComponentType returns the CycloneDX component type t names, lower-cased, or "" when t is not one. A value that is not a
// CycloneDX type (an ecosystem such as npm, an SPDX purpose with no equivalent) is not stored: it would be a guess.
func ComponentType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	if componentTypes[t] {
		return t
	}
	return ""
}

// CleanIdentityText strips embedded NUL bytes, trims whitespace, and cuts to the limit on a rune boundary.
// NOASSERTION and NONE (SPDX) mean that the document states nothing, so they are kept as nothing.
func CleanIdentityText(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\x00", ""))
	if strings.EqualFold(s, "NOASSERTION") || strings.EqualFold(s, "NONE") {
		return ""
	}
	if len(s) <= maxIdentityText {
		return s
	}
	s = s[:maxIdentityText]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// CleanCPE keeps a CPE 2.3 (cpe:2.3:...) or 2.2 (cpe:/...) name as written, and nothing else. A CPE is stored to be
// shown and exported; it is never used to match vulnerabilities (docs/53 section 4, internal/sbom/findings.go).
func CleanCPE(s string) string {
	s = CleanIdentityText(s)
	l := strings.ToLower(s)
	if strings.HasPrefix(l, "cpe:2.3:") || strings.HasPrefix(l, "cpe:/") {
		return s
	}
	return ""
}

// CleanAuthors drops empty names and keeps at most maxComponentAuths.
func CleanAuthors(in []string) []string {
	var out []string
	for _, a := range in {
		if a = CleanIdentityText(a); a != "" && len(out) < maxComponentAuths {
			out = append(out, a)
		}
	}
	return out
}

// CleanExternalRefs keeps the references whose url is an absolute http, https, git or ssh address (or mailto), at most
// maxComponentRefs, without duplicates. Anything else would become a link in the UI that points nowhere, or somewhere
// unsafe (javascript:).
func CleanExternalRefs(in []ExternalRef) []ExternalRef {
	var out []ExternalRef
	seen := map[ExternalRef]bool{}
	for _, r := range in {
		r.Type = strings.ToLower(CleanIdentityText(r.Type))
		r.URL = CleanIdentityText(r.URL)
		if r.URL == "" || !safeRefURL(r.URL) {
			continue
		}
		if r.Type == "" {
			r.Type = "other"
		}
		if seen[r] || len(out) >= maxComponentRefs {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

func safeRefURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "git", "ssh", "git+https", "git+ssh":
		return u.Host != ""
	case "mailto":
		return u.Opaque != ""
	}
	return false
}

// Internal packages (docs/54 W7, D160). A tenant lists purl patterns in Tenant.spec.internalPackages; a component whose
// purl matches one is internal, and is never sent outside the cluster (an external analyzer, later a public registry).

// MaxInternalPackages bounds the list on a tenant; the CRD says the same.
const MaxInternalPackages = 200

const maxInternalPattern = 512

// ValidateInternalPackages checks the patterns of Tenant.spec.internalPackages. A pattern is a package url without a
// version, qualifiers or subpath, in which * stands for any run of characters (slashes included) after the type:
// "pkg:maven/com.acme/*", "pkg:npm/@acme/*", "pkg:golang/github.com/acme/*". The type is written out, and a pattern
// names at least a namespace or a name: "pkg:npm/*" would mark a whole ecosystem internal, which is a mistake to refuse.
func ValidateInternalPackages(patterns []string) error {
	if len(patterns) > MaxInternalPackages {
		return fmt.Errorf("internalPackages: at most %d patterns, got %d", MaxInternalPackages, len(patterns))
	}
	for i, p := range patterns {
		if err := validateInternalPattern(p); err != nil {
			return fmt.Errorf("internalPackages[%d] %q: %w", i, p, err)
		}
	}
	return nil
}

func validateInternalPattern(p string) error {
	if p == "" || p != strings.TrimSpace(p) {
		return fmt.Errorf("a pattern is not empty and has no surrounding spaces")
	}
	if len(p) > maxInternalPattern {
		return fmt.Errorf("a pattern is at most %d characters", maxInternalPattern)
	}
	rest, ok := strings.CutPrefix(p, "pkg:")
	if !ok {
		return fmt.Errorf("a pattern starts with \"pkg:\"")
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || path == "" {
		return fmt.Errorf("a pattern is pkg:<type>/<namespace and name>, for example pkg:npm/@acme/*")
	}
	if !isPurlType(typ) {
		return fmt.Errorf("the type %q is lower-case letters, digits and . + -, starting with a letter, without *", typ)
	}
	if strings.ContainsAny(path, "?# \t\n") {
		return fmt.Errorf("a pattern has no qualifiers (?), subpath (#) or spaces")
	}
	if strings.Trim(path, "*/") == "" {
		return fmt.Errorf("a pattern names at least a namespace or a name, not only *")
	}
	// An @ that does not start a segment is a version: a pattern is on the package, not on a version.
	for _, seg := range strings.Split(path, "/") {
		if strings.Contains(strings.TrimPrefix(seg, "@"), "@") {
			return fmt.Errorf("a pattern has no version (@); an npm scope is written pkg:npm/@acme/*")
		}
	}
	if _, err := url.PathUnescape(path); err != nil {
		return fmt.Errorf("a pattern is a valid package url: %v", err)
	}
	return nil
}

func isPurlType(t string) bool {
	if t == "" || t[0] < 'a' || t[0] > 'z' {
		return false
	}
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '+', r == '-':
		default:
			return false
		}
	}
	return true
}

// InternalMatcher tells whether a component is one of the tenant's internal packages. The zero value matches nothing.
type InternalMatcher struct {
	patterns []string
}

// normalizePurlPath applies case normalization consistently to both tenant patterns and component purls.
// Case-sensitive ecosystems such as maven keep their original casing; ecosystems normalized by purl-spec
// (plus npm scopes/names) are lowercased so mixed-case patterns always match normalized component purls.
func normalizePurlPath(typ, p string) string {
	typ = strings.ToLower(typ)
	switch typ {
	case "alpm", "apk", "bitbucket", "brew", "composer", "deb", "github", "golang", "npm":
		return strings.ToLower(p)
	case "rpm", "qpkg":
		if i := strings.LastIndex(p, "/"); i >= 0 {
			return strings.ToLower(p[:i]) + p[i:]
		}
		return p
	case "bitnami", "chrome":
		if i := strings.LastIndex(p, "/"); i >= 0 {
			return p[:i+1] + strings.ToLower(p[i+1:])
		}
		return strings.ToLower(p)
	case "pypi":
		if i := strings.LastIndex(p, "/"); i >= 0 {
			return p[:i+1] + strings.ToLower(strings.ReplaceAll(p[i+1:], "_", "-"))
		}
		return strings.ToLower(strings.ReplaceAll(p, "_", "-"))
	}
	return p
}

// NewInternalMatcher builds the matcher of a tenant's patterns. A pattern that does not validate is skipped: the
// reconciler refuses such a list before it is stored, so this only guards against a row written by hand.
func NewInternalMatcher(patterns []string) InternalMatcher {
	var m InternalMatcher
	for _, p := range patterns {
		if validateInternalPattern(p) != nil {
			continue
		}
		typ, path, _ := strings.Cut(strings.TrimPrefix(p, "pkg:"), "/")
		if dec, err := url.PathUnescape(path); err == nil {
			path = dec
		}
		typ = strings.ToLower(typ)
		path = normalizePurlPath(typ, strings.TrimSuffix(path, "/"))
		m.patterns = append(m.patterns, typ+"/"+path)
	}
	return m
}

// Empty says whether the tenant lists no internal package.
func (m InternalMatcher) Empty() bool { return len(m.patterns) == 0 }

// Internal says whether the component's package url matches one of the patterns. A component without a package url
// matches nothing: there is nothing to compare, and a name alone says nothing about where a package comes from.
func (m InternalMatcher) Internal(c SBOMComponent) bool {
	if len(m.patterns) == 0 {
		return false
	}
	purl := c.Purl
	if purl == "" {
		purl = c.PurlBase
	}
	key := internalKey(purl)
	if key == "" {
		return false
	}
	for _, p := range m.patterns {
		if globMatch(p, key) {
			return true
		}
	}
	return false
}

// internalKey is "type/namespace/name" of a package url, decoded (an npm scope is @acme whether the reader wrote
// %40acme or @acme), without version, qualifiers or subpath.
func internalKey(purl string) string {
	purl = strings.TrimSpace(purl)
	if purl == "" {
		return ""
	}
	if p, err := packageurl.FromString(purl); err == nil {
		typ := strings.ToLower(p.Type)
		var path string
		if p.Namespace != "" {
			path = p.Namespace + "/"
		}
		path += p.Name
		return typ + "/" + normalizePurlPath(typ, path)
	}
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i > 0 && rest[i-1] != '/' {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok {
		return ""
	}
	if dec, err := url.PathUnescape(path); err == nil {
		path = dec
	}
	typ = strings.ToLower(typ)
	return typ + "/" + normalizePurlPath(typ, path)
}

// globMatch matches s against a pattern in which * stands for any run of characters, slashes included.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
