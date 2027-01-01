// Package registry asks package registries for the latest version of a package (docs/54 W2, D175), as
// Dependency-Track's repository meta analyzers do: one small client per ecosystem, a registry list in resolution
// order, credentials for a private registry, and the rule that an internal package is asked of internal registries
// only, so its name never reaches a public registry.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/package-url/packageurl-go"
	"golang.org/x/time/rate"
)

// Registry is one PackageRegistry or ClusterPackageRegistry in force.
type Registry struct {
	TenantID  string // isolates shared Resolver caches across tenants (H26)
	Key       string // a stable identity: "cluster/<name>" or "<namespace>/<name>"
	Ecosystem string // npm, pypi, maven, golang, cargo, nuget, rubygems, github, wolfi, chainguard
	URL       string
	Order     int  // resolutionOrder: lower is asked first
	Internal  bool // a registry of the organisation's own packages
	// Unavailable marks an internal registry whose credentials are missing/unsynced so its ownership patterns
	// still block fallback to public registries (H28).
	Unavailable bool
	// Packages are the names an internal registry owns: exact, or with one trailing * ("@acme/*", "com.acme:*").
	Packages []string
	// Credentials: Basic with Username and Password, or Bearer with Token (D175).
	Username, Password, Token string
	CacheValidity             time.Duration
	RateLimitPerMinute        int
}

// Package is a package as a purl names it, without its version.
type Package struct {
	Ecosystem string // the registry ecosystem (purl type gem is rubygems, golang is golang)
	Namespace string // npm scope (with @), Maven groupId, Go module path prefix
	Name      string
	Arch      string // optional APK architecture qualifier (defaults to x86_64)
}

// FullName is the package's name as its ecosystem writes it, and as Packages patterns are written:
// @scope/name for npm, groupId:artifactId for Maven, the module path for Go, the name otherwise.
func (p Package) FullName() string {
	switch {
	case p.Namespace == "":
		return p.Name
	case p.Ecosystem == "maven":
		return p.Namespace + ":" + p.Name
	default:
		return p.Namespace + "/" + p.Name
	}
}

// Latest is what a registry says about a package.
type Latest struct {
	Version   string
	CommitSHA string     // GitHub Actions / github: commit SHA that the latest release or tag points to
	Published *time.Time // nil when the registry does not say (npm dist-tags, RubyGems latest.json, NuGet flat container)
	Registry  string     // the Key of the registry that answered
}

// ErrNotFound means the registry does not have the package; the next registry is asked.
var ErrNotFound = errors.New("package not found in the registry")

// RateLimitError is returned when an upstream registry (e.g., GitHub API) refuses further calls until ResetAt.
type RateLimitError struct {
	Registry string
	ResetAt  time.Time
	Message  string
}

func (e *RateLimitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("rate limited until %s", e.ResetAt.UTC().Format(time.RFC3339))
}

// Ecosystems are the ecosystems a client is built for. The CRD lists exactly these (D175): an ecosystem is added to
// the CRD with its client, never before.
var Ecosystems = []string{"npm", "pypi", "maven", "golang", "cargo", "nuget", "rubygems", "github", "wolfi", "chainguard"}

type client func(ctx context.Context, f *fetcher, p Package) (Latest, error)

var clients = map[string]client{
	"npm": npmLatest, "pypi": pypiLatest, "maven": mavenLatest, "golang": goLatest,
	"cargo": cargoLatest, "nuget": nugetLatest, "rubygems": gemLatest,
	"github": githubLatest, "wolfi": apkLatest, "chainguard": apkLatest,
}

// EcosystemOfPurlType maps a purl type to a registry ecosystem; "" when no client reads it (or when namespace decides, as for apk).
func EcosystemOfPurlType(t string) string {
	switch strings.ToLower(t) {
	case "gem":
		return "rubygems"
	case "npm", "pypi", "maven", "golang", "cargo", "nuget", "github":
		return strings.ToLower(t)
	}
	return ""
}

// matches reports whether a package name is one of the patterns.
func matches(patterns []string, name string) bool {
	for _, p := range patterns {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		} else if p == name {
			return true
		}
	}
	return false
}

// Eligible returns the registries that may be asked about a package, in resolution order. An internal registry
// whose patterns name the package owns it: then only the internal registries that name it are asked, so the name of
// an internal package never reaches a public registry, and a public package of the same name (dependency confusion)
// is never taken for it. Any other package is asked of the non-internal registries only: an internal mirror is not
// the source of truth for public packages (Dependency-Track's rule, RepositoryMetaAnalyzerTask).
func Eligible(regs []Registry, p Package) []Registry {
	var owners, public []Registry
	name := p.FullName()
	for _, r := range regs {
		if r.Ecosystem != p.Ecosystem {
			continue
		}
		switch {
		case r.Internal && matches(r.Packages, name):
			owners = append(owners, r)
		case !r.Internal:
			public = append(public, r)
		}
	}
	out := public
	if len(owners) > 0 {
		out = owners
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].Key < out[j].Key
	})
	return out
}

type ghTagFlight struct {
	mu   sync.Mutex
	refs int
}

// Resolver asks registries, each under its own rate limit.
type Resolver struct {
	HTTP     *http.Client
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	apkCache map[string]*apkIndexCache
	apkMu    map[string]*sync.Mutex
	ghTags   map[string]*ghTagCache
	ghTagsMu map[string]*ghTagFlight
	now      func() time.Time
}

// NewResolver makes a resolver with a 20 s timeout per request. Redirects keep the default policy, which does not
// send the Authorization header to another host.
func NewResolver() *Resolver {
	return &Resolver{
		HTTP:     &http.Client{Timeout: 20 * time.Second},
		limiters: map[string]*rate.Limiter{},
		apkCache: map[string]*apkIndexCache{},
		apkMu:    map[string]*sync.Mutex{},
		ghTags:   map[string]*ghTagCache{},
		ghTagsMu: map[string]*ghTagFlight{},
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func (r *Resolver) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func (r *Resolver) limiter(reg Registry) *rate.Limiter {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.limiters[reg.Key]
	per := reg.RateLimitPerMinute
	if per <= 0 {
		per = 60
	}
	if !ok || l.Limit() != rate.Limit(float64(per)/60) {
		l = rate.NewLimiter(rate.Limit(float64(per)/60), 1)
		r.limiters[reg.Key] = l
	}
	return l
}

// Resolve asks the eligible registries in order and returns the first that has the package. The first answer wins,
// unlike Dependency-Track, which asks every registry and keeps the last answer (its own FIXME in
// RepositoryMetaAnalyzerTask): resolutionOrder then means what it says. When every registry fails, the errors are
// joined; ErrNotFound alone means no registry has it.
func (r *Resolver) Resolve(ctx context.Context, regs []Registry, p Package) (Latest, error) {
	return r.ResolveWith(ctx, r.HTTP, regs, p)
}

// ResolveWith is Resolve with the HTTP client of one tenant (its SSRF scope, D175).
func (r *Resolver) ResolveWith(ctx context.Context, hc *http.Client, regs []Registry, p Package) (Latest, error) {
	eligible := Eligible(regs, p)
	if len(eligible) == 0 {
		return Latest{}, fmt.Errorf("no %s registry may be asked about %s", p.Ecosystem, p.FullName())
	}
	c, ok := clients[p.Ecosystem]
	if !ok {
		return Latest{}, fmt.Errorf("no client for ecosystem %q", p.Ecosystem)
	}
	var errs []error
	for _, reg := range eligible {
		l := r.limiter(reg)
		if err := l.Wait(ctx); err != nil {
			return Latest{}, err
		}
		res, err := c(ctx, &fetcher{http: hc, reg: reg, resolver: r, wait: l.Wait}, p)
		if err == nil && strings.TrimSpace(res.Version) != "" {
			res.Registry = reg.Key
			return res, nil
		}
		if err == nil {
			err = ErrNotFound
		}
		if !errors.Is(err, ErrNotFound) {
			err = fmt.Errorf("%s: %w", reg.Key, err)
		}
		errs = append(errs, err)
	}
	return Latest{}, errors.Join(errs...)
}

// maxBody bounds a registry answer: PyPI's JSON for a package with thousands of releases is a few megabytes.
const maxBody = 16 << 20

// fetcher makes one registry's requests, with its credentials.
type fetcher struct {
	http         *http.Client
	reg          Registry
	resolver     *Resolver
	wait         func(context.Context) error // the registry's rate limit, for a client that makes several requests
	registration string                      // NuGet: where the registrations are, once the service index was read
	headers      map[string]string           // optional extra request headers (e.g., GitHub API version)
}

// base is the registry's URL without a trailing slash.
func (f *fetcher) base() string { return strings.TrimRight(f.reg.URL, "/") }

// get fetches url and returns the body of a 200 answer. 404 and 410 are ErrNotFound.
func (f *fetcher) get(ctx context.Context, url, accept string) ([]byte, http.Header, error) {
	return f.request(ctx, http.MethodGet, url, accept, maxBody)
}

// getLimit fetches url with an explicit maximum body size (used for repository-wide APKINDEX.tar.gz).
func (f *fetcher) getLimit(ctx context.Context, url, accept string, limit int64) ([]byte, http.Header, error) {
	return f.request(ctx, http.MethodGet, url, accept, limit)
}

// cacheKey uniquely identifies cached responses by tenant, registry key, effective base URL, and credential digest (H26).
func (f *fetcher) cacheKey(parts ...string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(f.reg.Username + "\x00" + f.reg.Password + "\x00" + f.reg.Token))
	credDigest := hex.EncodeToString(h.Sum(nil))[:16]
	all := make([]string, 0, 4+len(parts))
	all = append(all, f.reg.TenantID, f.reg.Key, f.base(), credDigest)
	all = append(all, parts...)
	return strings.Join(all, "\x00")
}

// sameCredentialOrigin reports whether targetRaw uses HTTPS and shares the exact scheme, hostname, and effective port
// of baseRaw so credentials are never sent cross-origin or over downgraded HTTP (H27).
func sameCredentialOrigin(baseRaw, targetRaw string) bool {
	base, err1 := url.Parse(strings.TrimSpace(baseRaw))
	target, err2 := url.Parse(strings.TrimSpace(targetRaw))
	if err1 != nil || err2 != nil || base.Host == "" || target.Host == "" {
		return false
	}
	if !strings.EqualFold(target.Scheme, "https") || !strings.EqualFold(base.Scheme, "https") {
		return false
	}
	effPort := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(base.Hostname(), target.Hostname()) && effPort(base) == effPort(target)
}

// head asks for the headers of url only.
func (f *fetcher) head(ctx context.Context, url string) (http.Header, error) {
	_, h, err := f.request(ctx, http.MethodHead, url, "", maxBody)
	return h, err
}

func (f *fetcher) request(ctx context.Context, method, url, accept string, limit int64) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	for k, v := range f.headers {
		req.Header.Set(k, v)
	}
	// crates.io refuses requests without a User-Agent; a generic one, with no deployment details (it reaches the public).
	req.Header.Set("User-Agent", "rampart-registry-client")
	// Send credentials only to the configured HTTPS origin so cross-origin URLs returned inside service
	// index documents (e.g. NuGet @id) or scheme downgrades never leak Basic/Bearer tokens (H27).
	if sameCredentialOrigin(f.reg.URL, url) {
		switch {
		case f.reg.Username != "":
			req.SetBasicAuth(f.reg.Username, f.reg.Password)
		case f.reg.Token != "":
			req.Header.Set("Authorization", "Bearer "+f.reg.Token)
		}
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, nil, ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || strings.TrimSpace(resp.Header.Get("Retry-After")) != "")):
		return nil, nil, parseRateLimit(resp.Header, f.reg.Key, method, url, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, nil, fmt.Errorf("%s %s: HTTP %d", method, redact(url), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(body)) > limit {
		return nil, nil, fmt.Errorf("GET %s: the answer is larger than %d bytes", redact(url), limit)
	}
	return body, resp.Header, nil
}

// redact drops user information from a URL before it reaches a log or an error stored for the UI.
func redact(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		if at := strings.Index(u[i+3:], "@"); at >= 0 && !strings.Contains(u[i+3:i+3+at], "/") {
			return u[:i+3] + u[i+3+at+1:]
		}
	}
	return u
}

// PackageOfPurl reads a package url, with or without its version, as the package a registry is asked about; false
// when its type (or namespace, for apk) has no client. purl percent-encoding is undone (pkg:npm/%40acme/core is @acme/core).
// Sub-actions under pkg:github/owner/repo/subpath normalize to owner/repo so GitHub Releases/Tags API resolves the repo.
func PackageOfPurl(purl string) (Package, bool) {
	p, err := packageurl.FromString(purl)
	if err != nil {
		return Package{}, false
	}
	t := strings.ToLower(p.Type)
	ns := p.Namespace
	name := p.Name
	switch t {
	case "apk":
		nsLower := strings.ToLower(ns)
		if (nsLower == "wolfi" || nsLower == "chainguard") && name != "" {
			rawArch, hasArch := p.Qualifiers.Map()["arch"]
			arch := ""
			if hasArch && strings.TrimSpace(rawArch) != "" {
				arch = normalizeAPKArch(rawArch)
				if arch == "" {
					return Package{}, false // explicitly invalid arch must not fall back to default x86_64 (04-072)
				}
			}
			return Package{Ecosystem: nsLower, Namespace: nsLower, Name: name, Arch: arch}, true
		}
		return Package{}, false
	case "github":
		if ns == "" || name == "" {
			return Package{}, false
		}
		// Normalize nested paths like pkg:github/github/codeql-action/analyze -> owner=github, repo=codeql-action.
		if owner, rest, ok := strings.Cut(ns, "/"); ok && owner != "" {
			repo, _, _ := strings.Cut(rest, "/")
			if repo != "" {
				return Package{Ecosystem: "github", Namespace: owner, Name: repo}, true
			}
		}
		return Package{Ecosystem: "github", Namespace: ns, Name: name}, true
	}
	eco := EcosystemOfPurlType(t)
	if eco == "" || name == "" {
		return Package{}, false
	}
	return Package{Ecosystem: eco, Namespace: ns, Name: name}, true
}

// PurlTypes are the purl prefix patterns (without pkg: and trailing /%) of the ecosystems given, for selecting packages.
// rubygems maps to gem; wolfi and chainguard map to apk/wolfi and apk/chainguard so Alpine apk packages are never queried.
func PurlTypes(ecosystems []string) []string {
	var out []string
	for _, e := range ecosystems {
		switch e {
		case "rubygems":
			out = append(out, "gem")
		case "wolfi":
			out = append(out, "apk/wolfi")
		case "chainguard":
			out = append(out, "apk/chainguard")
		default:
			out = append(out, e)
		}
	}
	return out
}
