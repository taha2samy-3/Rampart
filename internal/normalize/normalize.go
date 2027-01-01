package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/package-url/packageurl-go"
	"golang.org/x/text/unicode/norm"
)

var whitespaceRegex = regexp.MustCompile(`\s+`)

// NFC trims and normalizes a UTF-8 string to Unicode Normalization Form C (D11).
func NFC(s string) string {
	return norm.NFC.String(strings.TrimSpace(s))
}

// CleanPath standardizes repository and file paths: resolves forward slashes, strips leading './'.
func CleanPath(p string) string {
	clean := strings.ReplaceAll(p, "\\", "/")
	clean = strings.TrimPrefix(clean, "./")
	clean = path.Clean(clean)
	if clean == "." {
		return ""
	}
	return NFC(clean)
}

// NormalizeURL strips credentials, query parameters, and fragment and lowercases host to derive a stable DAST URL target (D11).
func NormalizeURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil {
		return NFC(stripUserinfo(trimmed))
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.Host = strings.ToLower(u.Host)
	return NFC(u.String())
}

// stripUserinfo removes any userinfo@ prefix inside the authority segment (before '/', '?', or '#').
func stripUserinfo(raw string) string {
	prefix := ""
	rest := raw
	if idx := strings.Index(raw, "://"); idx != -1 {
		prefix = raw[:idx+3]
		rest = raw[idx+3:]
	}
	end := len(rest)
	for _, sep := range []string{"/", "?", "#"} {
		if i := strings.Index(rest, sep); i != -1 && i < end {
			end = i
		}
	}
	authority := rest[:end]
	if at := strings.LastIndex(authority, "@"); at != -1 {
		return prefix + authority[at+1:] + rest[end:]
	}
	return raw
}

// ComputeSnippetHash derives a deterministic hash over whitespace-normalized code snippets (D11).
func ComputeSnippetHash(snippet string) string {
	trimmed := strings.TrimSpace(snippet)
	if trimmed == "" {
		return ""
	}
	normalized := whitespaceRegex.ReplaceAllString(trimmed, " ")
	hash := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(hash[:])
}

// ComputeSecretHash derives the SHA-256 digest of an exposed secret value (D11).
func ComputeSecretHash(secret string) string {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return ""
	}
	hash := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(hash[:])
}

// CanonicalScannerFamily normalizes scanner names per normative D11.
func CanonicalScannerFamily(toolDriverName string) string {
	name := strings.ToLower(strings.TrimSpace(toolDriverName))
	switch name {
	case "semgrep":
		return "semgrep"
	case "codeql":
		return "codeql"
	case "trivy":
		return "trivy"
	case "grype":
		return "grype"
	case "gitleaks":
		return "gitleaks"
	case "checkov":
		return "checkov"
	case "bandit":
		return "bandit"
	case "nuclei":
		return "nuclei"
	case "snyk":
		return "snyk"
	case "zap", "owasp zap":
		return "zap"
	case "kics":
		return "kics"
	case "dependency-check":
		return "dependency-check"
	case "osv-scanner":
		return "osv-scanner"
	case "scorecard":
		return "scorecard"
	case "hadolint":
		return "hadolint"
	default:
		if name == "" {
			return "sarif:unknown"
		}
		return "sarif:" + name
	}
}

// CanonicalPURL parses a raw Package URL, re-serializes canonically, and derives purl_base without version/qualifiers (docs/05 §3).
func CanonicalPURL(raw string) (canonical string, purlBase string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", nil
	}

	p, err := packageurl.FromString(trimmed)
	if err != nil {
		// Fallback for non-standard PURLs: strip '@' version and '?' qualifiers
		base := trimmed
		if idx := strings.Index(base, "?"); idx != -1 {
			base = base[:idx]
		}
		if idx := strings.Index(base, "@"); idx != -1 {
			base = base[:idx]
		}
		return trimmed, base, nil
	}

	canonical = p.ToString()

	// Derive purl_base by removing version, qualifiers and subpath
	p.Version = ""
	p.Qualifiers = nil
	p.Subpath = ""
	purlBase = p.ToString()

	return canonical, purlBase, nil
}

// CanonicalVulnID picks the identifier a finding is keyed and shown by (docs/16 D11): a CVE if there is one (the
// lowest, if several), else the lowest GHSA, else the first identifier. CVE ids are upper-cased, GHSA ids have a
// lower-cased body (docs/05 section 3); other identifiers are kept as written.
func CanonicalVulnID(ids []string) string {
	var cves, ghsas []string
	first := ""
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		switch upper := strings.ToUpper(id); {
		case strings.HasPrefix(upper, "CVE-"):
			cves = append(cves, upper)
		case strings.HasPrefix(upper, "GHSA-"):
			ghsas = append(ghsas, "GHSA-"+strings.ToLower(id[len("GHSA-"):]))
		case first == "":
			first = id
		}
	}
	switch {
	case len(cves) > 0:
		sort.Strings(cves)
		return cves[0]
	case len(ghsas) > 0:
		sort.Strings(ghsas)
		return ghsas[0]
	}
	return first
}
