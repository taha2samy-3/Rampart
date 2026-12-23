// Package registry asks package registries for the latest version of a package (docs/54 W2, D175), as
// Dependency-Track's repository meta analyzers do: one small client per ecosystem, a registry list in resolution
// order, credentials for a private registry, and the rule that an internal package is asked of internal registries
// only, so its name never reaches a public registry.
package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/package-url/packageurl-go"
	"golang.org/x/time/rate"
)

// Registry is one PackageRegistry or ClusterPackageRegistry in force.
type Registry struct {
	Key       string // a stable identity: "cluster/<name>" or "<namespace>/<name>"
	Ecosystem string // npm, pypi, maven, golang, cargo, nuget, rubygems
	URL       string
	Order     int  // resolutionOrder: lower is asked first
	Internal  bool // a registry of the organisation's own packages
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
	Published *time.Time // nil when the registry does not say (npm dist-tags, RubyGems latest.json, NuGet flat container)
	Registry  string     // the Key of the registry that answered
}

// ErrNotFound means the registry does not have the package; the next registry is asked.
var ErrNotFound = errors.New("package not found in the registry")

// Ecosystems are the ecosystems a client is built for. The CRD lists exactly these (D175): an ecosystem is added to
// the CRD with its client, never before.
var Ecosystems = []string{"npm", "pypi", "maven", "golang", "cargo", "nuget", "rubygems"}

type client func(ctx context.Context, f *fetcher, p Package) (Latest, error)

var clients = map[string]client{
	"npm": npmLatest, "pypi": pypiLatest, "maven": mavenLatest, "golang": goLatest,
	"cargo": cargoLatest, "nuget": nugetLatest, "rubygems": gemLatest,
}

// EcosystemOfPurlType maps a purl type to a registry ecosystem; "" when no client reads it.
func EcosystemOfPurlType(t string) string {
	switch strings.ToLower(t) {
	case "gem":
		return "rubygems"
	case "npm", "pypi", "maven", "golang", "cargo", "nuget":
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

// Resolver asks registries, each under its own rate limit.
type Resolver struct {
	HTTP     *http.Client
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

// NewResolver makes a resolver with a 20 s timeout per request. Redirects keep the default policy, which does not
// send the Authorization header to another host.
func NewResolver() *Resolver {
	return &Resolver{HTTP: &http.Client{Timeout: 20 * time.Second}, limiters: map[string]*rate.Limiter{}}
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
		if err := r.limiter(reg).Wait(ctx); err != nil {
			return Latest{}, err
		}
		l, err := c(ctx, &fetcher{http: hc, reg: reg}, p)
		if err == nil && strings.TrimSpace(l.Version) != "" {
			l.Registry = reg.Key
			return l, nil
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
	wait         func(context.Context) error // the registry's rate limit, for a client that makes several requests
	registration string                      // NuGet: where the registrations are, once the service index was read
}

// base is the registry's URL without a trailing slash.
func (f *fetcher) base() string { return strings.TrimRight(f.reg.URL, "/") }

// get fetches url and returns the body of a 200 answer. 404 and 410 are ErrNotFound.
func (f *fetcher) get(ctx context.Context, url, accept string) ([]byte, http.Header, error) {
	return f.request(ctx, http.MethodGet, url, accept)
}

// head asks for the headers of url only.
func (f *fetcher) head(ctx context.Context, url string) (http.Header, error) {
	_, h, err := f.request(ctx, http.MethodHead, url, "")
	return h, err
}

func (f *fetcher) request(ctx context.Context, method, url, accept string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return nil, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	// crates.io refuses requests without a User-Agent; a generic one, with no deployment details (it reaches the public).
	req.Header.Set("User-Agent", "rampart-registry-client")
	switch {
	case f.reg.Username != "":
		req.SetBasicAuth(f.reg.Username, f.reg.Password)
	case f.reg.Token != "":
		req.Header.Set("Authorization", "Bearer "+f.reg.Token)
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, nil, fmt.Errorf("%s %s: HTTP %d", method, redact(url), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxBody {
		return nil, nil, fmt.Errorf("GET %s: the answer is larger than %d bytes", redact(url), maxBody)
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
// when its type has no client. purl percent-encoding is undone (pkg:npm/%40acme/core is @acme/core).
func PackageOfPurl(purl string) (Package, bool) {
	p, err := packageurl.FromString(purl)
	if err != nil {
		return Package{}, false
	}
	eco := EcosystemOfPurlType(p.Type)
	if eco == "" || p.Name == "" {
		return Package{}, false
	}
	return Package{Ecosystem: eco, Namespace: p.Namespace, Name: p.Name}, true
}

// PurlTypes are the purl types of the ecosystems given, for selecting packages (rubygems is gem).
func PurlTypes(ecosystems []string) []string {
	var out []string
	for _, e := range ecosystems {
		if e == "rubygems" {
			out = append(out, "gem")
		} else {
			out = append(out, e)
		}
	}
	return out
}
