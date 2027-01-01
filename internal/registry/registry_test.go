package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The fixtures in testdata are real answers of the public registries, fetched on 2026-12-22 (large ones trimmed to the
// fields read, with their structure kept): npm dist-tags of @types/node, PyPI JSON of six, Maven Central metadata of
// junit:junit, the Go proxy's @latest of github.com/BurntSushi/toml, crates.io of itoa, the NuGet flat container of
// Newtonsoft.Json, and RubyGems latest.json of rake.

// fakeRegistry answers a fixed set of paths and records what it was asked.
type fakeRegistry struct {
	*httptest.Server
	mu     sync.Mutex
	paths  []string
	auth   []string
	routes map[string]route
}

type route struct {
	status  int
	body    string
	headers map[string]string
}

func newFake(t *testing.T, routes map[string]route) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{routes: routes}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.EscapedPath())
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		rt, ok := f.routes[r.Method+" "+r.URL.EscapedPath()]
		if !ok {
			rt, ok = f.routes[r.URL.EscapedPath()]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		for k, v := range rt.headers {
			w.Header().Set(k, v)
		}
		if rt.status != 0 {
			w.WriteHeader(rt.status)
		}
		_, _ = w.Write([]byte(rt.body))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeRegistry) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func resolve(t *testing.T, regs []Registry, p Package) (Latest, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return NewResolver().Resolve(ctx, regs, p)
}

func TestClients_ReadTheRealAnswers(t *testing.T) {
	srv := newFake(t, map[string]route{
		"/-/package/@types%2Fnode/dist-tags":        {body: fixture(t, "npm-types-node.json")},
		"/pypi/six/json":                            {body: fixture(t, "pypi-six.json")},
		"/junit/junit/maven-metadata.xml":           {body: fixture(t, "maven-junit.xml")},
		"HEAD /junit/junit/4.13.2/junit-4.13.2.pom": {headers: map[string]string{"Last-Modified": "Sat, 13 Feb 2021 16:31:54 GMT"}},
		"/github.com/!burnt!sushi/toml/@latest":     {body: fixture(t, "go-toml.json")},
		"/api/v1/crates/itoa":                       {body: fixture(t, "cargo-itoa.json")},
		"/newtonsoft.json/index.json":               {body: fixture(t, "nuget-newtonsoft.json")},
		"/api/v1/versions/rake/latest.json":         {body: fixture(t, "gem-rake.json")},
	})
	date := func(s string) *time.Time { t, _ := time.Parse(time.RFC3339Nano, s); return &t }
	for _, c := range []struct {
		pkg       Package
		version   string
		published *time.Time
	}{
		{Package{Ecosystem: "npm", Namespace: "@types", Name: "node"}, "26.6.12", nil},
		// the earliest file of the release; the project name is normalised (PEP 503)
		{Package{Ecosystem: "pypi", Name: "Six"}, "1.17.0", date("2024-12-04T17:35:26.475808Z")},
		{Package{Ecosystem: "maven", Namespace: "junit", Name: "junit"}, "4.13.2", date("2021-02-13T16:31:54Z")},
		{Package{Ecosystem: "golang", Namespace: "github.com/BurntSushi", Name: "toml"}, "v1.6.0", date("2025-12-18T12:15:22Z")},
		{Package{Ecosystem: "cargo", Name: "itoa"}, "1.0.19", date("2026-11-09T01:42:29.996457Z")},
		// the newest entries are 14.0.1-beta1 and -beta2: the latest is the highest stable one
		{Package{Ecosystem: "nuget", Name: "Newtonsoft.Json"}, "13.0.4", nil},
		{Package{Ecosystem: "rubygems", Name: "rake"}, "13.4.2", nil},
	} {
		got, err := resolve(t, []Registry{{Key: "cluster/" + c.pkg.Ecosystem, Ecosystem: c.pkg.Ecosystem, URL: srv.URL}}, c.pkg)
		if err != nil {
			t.Errorf("%s %s: %v", c.pkg.Ecosystem, c.pkg.FullName(), err)
			continue
		}
		if got.Version != c.version || got.Registry != "cluster/"+c.pkg.Ecosystem {
			t.Errorf("%s %s: %+v, want %s", c.pkg.Ecosystem, c.pkg.FullName(), got, c.version)
		}
		switch {
		case c.published == nil && got.Published != nil:
			t.Errorf("%s: this API gives no date, got %v", c.pkg.Ecosystem, got.Published)
		case c.published != nil && (got.Published == nil || !got.Published.Equal(*c.published)):
			t.Errorf("%s: published %v, want %v", c.pkg.Ecosystem, got.Published, c.published)
		}
	}
}

func TestClients_NotFoundAndEdgeAnswers(t *testing.T) {
	srv := newFake(t, map[string]route{
		"/api/v1/versions/nothing/latest.json": {body: `{"version":"unknown"}`}, // what RubyGems answers, checked live
		"/-/package/gone/dist-tags":            {body: `{}`},                    // an unpublished npm package keeps no latest
		"/org/acme/lib/maven-metadata.xml":     {body: `<metadata><versioning><latest>2.0-SNAPSHOT</latest><release></release></versioning></metadata>`},
		"/github.com/acme/old/@latest":         {status: http.StatusGone},
		"/api/v1/crates/broken":                {status: http.StatusInternalServerError},
	})
	reg := func(eco string) []Registry { return []Registry{{Key: "r", Ecosystem: eco, URL: srv.URL}} }
	for _, c := range []struct {
		pkg  Package
		want error
	}{
		{Package{Ecosystem: "rubygems", Name: "nothing"}, ErrNotFound},
		{Package{Ecosystem: "npm", Name: "gone"}, ErrNotFound},
		{Package{Ecosystem: "golang", Namespace: "github.com/acme", Name: "old"}, ErrNotFound},
		{Package{Ecosystem: "pypi", Name: "absent"}, ErrNotFound},
	} {
		if _, err := resolve(t, reg(c.pkg.Ecosystem), c.pkg); !errors.Is(err, c.want) {
			t.Errorf("%s %s: %v, want %v", c.pkg.Ecosystem, c.pkg.Name, err, c.want)
		}
	}
	// An empty <release> falls back to <latest> (Dependency-Track stores "" here).
	got, err := resolve(t, reg("maven"), Package{Ecosystem: "maven", Namespace: "org.acme", Name: "lib"})
	if err != nil || got.Version != "2.0-SNAPSHOT" {
		t.Fatalf("maven fallback to <latest>: %+v %v", got, err)
	}
	// A server error is an error, not "not found", and says which registry failed.
	_, err = resolve(t, reg("cargo"), Package{Ecosystem: "cargo", Name: "broken"})
	if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "r:") {
		t.Fatalf("a 500 is reported with its registry: %v", err)
	}
}

func TestNuGet_ServiceIndexLeadsToTheFlatContainer(t *testing.T) {
	srv := newFake(t, map[string]route{
		"/flat/newtonsoft.json/index.json": {body: fixture(t, "nuget-newtonsoft.json")},
	})
	srv.routes["/v3/index.json"] = route{body: `{"version":"3.0.0","resources":[{"@id":"` + srv.URL + `/query","@type":"SearchQueryService"},{"@id":"` + srv.URL + `/flat/","@type":"PackageBaseAddress/3.0.0"}]}`}
	got, err := resolve(t, []Registry{{Key: "nuget", Ecosystem: "nuget", URL: srv.URL + "/v3/index.json"}}, Package{Ecosystem: "nuget", Name: "Newtonsoft.Json"})
	if err != nil || got.Version != "13.0.4" {
		t.Fatalf("service index: %+v %v", got, err)
	}
	srv.routes["/bad/index.json"] = route{body: `{"resources":[]}`}
	if _, err := resolve(t, []Registry{{Key: "nuget", Ecosystem: "nuget", URL: srv.URL + "/bad/index.json"}}, Package{Ecosystem: "nuget", Name: "x"}); err == nil || !strings.Contains(err.Error(), "PackageBaseAddress") {
		t.Fatalf("an index without a package base address: %v", err)
	}
}

func TestCredentials_BasicBearerOrNone(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"version":"1.0"}`))
	}))
	defer srv.Close()
	p := Package{Ecosystem: "rubygems", Name: "rake"}
	res := NewResolver()
	res.HTTP = srv.Client()
	for i, c := range []struct {
		reg  Registry
		want string
	}{
		{Registry{Key: "basic", Ecosystem: "rubygems", URL: srv.URL, Username: "ci", Password: "s3cret"}, "Basic Y2k6czNjcmV0"},
		{Registry{Key: "token", Ecosystem: "rubygems", URL: srv.URL, Token: "tok"}, "Bearer tok"},
		{Registry{Key: "none", Ecosystem: "rubygems", URL: srv.URL}, ""},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := res.Resolve(ctx, []Registry{c.reg}, p)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		got := auths[i]
		mu.Unlock()
		if got != c.want {
			t.Errorf("%s: Authorization %q, want %q", c.reg.Key, got, c.want)
		}
	}
}

// Go's client does not forward Authorization to another host on a redirect; a registry that redirects to a CDN must
// not receive the private registry's credential there.
func TestCredentials_NotSentAcrossARedirect(t *testing.T) {
	cdn := newFake(t, map[string]route{"/rake.json": {body: `{"version":"2.0"}`}})
	origin := newFake(t, map[string]route{})
	origin.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(cdn.URL, "127.0.0.1", "localhost", 1)+"/rake.json", http.StatusFound)
	})
	got, err := resolve(t, []Registry{{Key: "r", Ecosystem: "rubygems", URL: origin.URL, Token: "secret-token"}}, Package{Ecosystem: "rubygems", Name: "rake"})
	if err != nil || got.Version != "2.0" {
		t.Fatalf("redirect followed: %+v %v", got, err)
	}
	cdn.mu.Lock()
	defer cdn.mu.Unlock()
	if len(cdn.auth) != 1 || cdn.auth[0] != "" {
		t.Fatalf("the credential reached another host: %q", cdn.auth)
	}
}

func TestEligible_InternalPackagesNeverReachAPublicRegistry(t *testing.T) {
	public := newFake(t, map[string]route{
		"/-/package/@acme%2Fbilling/dist-tags": {body: `{"latest":"99.0.0"}`}, // a public package squatting the internal name
		"/-/package/lodash/dist-tags":          {body: `{"latest":"4.17.21"}`},
	})
	internal := newFake(t, map[string]route{
		"/-/package/@acme%2Fbilling/dist-tags": {body: `{"latest":"3.1.0"}`},
	})
	regs := []Registry{
		{Key: "cluster/npmjs", Ecosystem: "npm", URL: public.URL, Order: 0},
		{Key: "acme/nexus", Ecosystem: "npm", URL: internal.URL, Order: 10, Internal: true, Packages: []string{"@acme/*"}},
	}
	got, err := resolve(t, regs, Package{Ecosystem: "npm", Namespace: "@acme", Name: "billing"})
	if err != nil || got.Version != "3.1.0" || got.Registry != "acme/nexus" {
		t.Fatalf("an internal package is resolved by its internal registry: %+v %v", got, err)
	}
	for _, p := range public.asked() {
		if strings.Contains(p, "acme") {
			t.Fatalf("the internal name reached the public registry: %s", p)
		}
	}
	got, err = resolve(t, regs, Package{Ecosystem: "npm", Name: "lodash"})
	if err != nil || got.Registry != "cluster/npmjs" {
		t.Fatalf("a public package is resolved publicly: %+v %v", got, err)
	}
	if len(internal.asked()) != 1 {
		t.Fatalf("the internal mirror is not asked about public packages: %v", internal.asked())
	}
	// An internal registry whose patterns do not name the package does not own it.
	if e := Eligible(regs, Package{Ecosystem: "npm", Name: "react"}); len(e) != 1 || e[0].Key != "cluster/npmjs" {
		t.Fatalf("eligible for react: %+v", e)
	}
	// Maven names are groupId:artifactId.
	mvn := []Registry{{Key: "m", Ecosystem: "maven", Internal: true, Packages: []string{"com.acme:*"}}}
	if e := Eligible(mvn, Package{Ecosystem: "maven", Namespace: "com.acme", Name: "core"}); len(e) != 1 {
		t.Fatal("com.acme:core is owned by com.acme:*")
	}
}

func TestResolutionOrder_FirstAnswerWins(t *testing.T) {
	first := newFake(t, map[string]route{"/pypi/requests/json": {body: `{"info":{"version":"2.32.3"}}`}})
	second := newFake(t, map[string]route{"/pypi/requests/json": {body: `{"info":{"version":"9.9.9"}}`}, "/pypi/flask/json": {body: `{"info":{"version":"3.1.0"}}`}})
	regs := []Registry{
		{Key: "b", Ecosystem: "pypi", URL: second.URL, Order: 20},
		{Key: "a", Ecosystem: "pypi", URL: first.URL, Order: 10},
	}
	got, err := resolve(t, regs, Package{Ecosystem: "pypi", Name: "requests"})
	if err != nil || got.Version != "2.32.3" || got.Registry != "a" {
		t.Fatalf("order 10 answers first: %+v %v", got, err)
	}
	if n := len(second.asked()); n != 0 {
		t.Fatalf("the second registry is not asked once the first answered: %v", second.asked())
	}
	// Not found in the first, found in the second.
	got, err = resolve(t, regs, Package{Ecosystem: "pypi", Name: "flask"})
	if err != nil || got.Registry != "b" {
		t.Fatalf("falls through to the next registry: %+v %v", got, err)
	}
	if _, err := resolve(t, regs, Package{Ecosystem: "npm", Name: "x"}); err == nil || !strings.Contains(err.Error(), "no npm registry") {
		t.Fatalf("no registry for the ecosystem: %v", err)
	}
}

func TestHelpers(t *testing.T) {
	if got := goModuleEscape("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Errorf("goModuleEscape: %s", got)
	}
	if got := redact("https://user:pass@nexus.acme/repo"); got != "https://nexus.acme/repo" {
		t.Errorf("redact: %s", got)
	}
	if got := redact("https://nexus.acme/a@b"); got != "https://nexus.acme/a@b" {
		t.Errorf("redact keeps an @ in the path: %s", got)
	}
	for in, want := range map[string]string{"gem": "rubygems", "npm": "npm", "golang": "golang", "github": "github", "apk": "", "deb": "", "PyPI": "pypi"} {
		if got := EcosystemOfPurlType(in); got != want {
			t.Errorf("EcosystemOfPurlType(%s) = %s", in, got)
		}
	}
	if (Package{Ecosystem: "maven", Namespace: "g", Name: "a"}).FullName() != "g:a" || (Package{Ecosystem: "npm", Namespace: "@s", Name: "n"}).FullName() != "@s/n" {
		t.Error("FullName")
	}
}

func TestPackageOfPurl(t *testing.T) {
	cases := map[string]Package{
		"pkg:npm/%40acme/core":                           {Ecosystem: "npm", Namespace: "@acme", Name: "core"},
		"pkg:npm/lodash@4.17.21":                         {Ecosystem: "npm", Name: "lodash"},
		"pkg:maven/junit/junit@4.13.2":                   {Ecosystem: "maven", Namespace: "junit", Name: "junit"},
		"pkg:golang/github.com/pelletier/go-toml":        {Ecosystem: "golang", Namespace: "github.com/pelletier", Name: "go-toml"},
		"pkg:gem/rake@13.4.2":                            {Ecosystem: "rubygems", Name: "rake"},
		"pkg:pypi/six":                                   {Ecosystem: "pypi", Name: "six"},
		"pkg:github/actions/checkout@v4.1.0":             {Ecosystem: "github", Namespace: "actions", Name: "checkout"},
		"pkg:github/github/codeql-action/analyze@v3":     {Ecosystem: "github", Namespace: "github", Name: "codeql-action"},
		"pkg:apk/wolfi/busybox@1.37.0-r2?arch=x86_64":    {Ecosystem: "wolfi", Namespace: "wolfi", Name: "busybox", Arch: "x86_64"},
		"pkg:apk/chainguard/openssl@3.4.1-r1?arch=arm64": {Ecosystem: "chainguard", Namespace: "chainguard", Name: "openssl", Arch: "aarch64"},
	}
	for in, want := range cases {
		got, ok := PackageOfPurl(in)
		if !ok || got != want {
			t.Errorf("PackageOfPurl(%q) = %+v %v, want %+v", in, got, ok, want)
		}
	}
	if p, _ := PackageOfPurl("pkg:golang/github.com/pelletier/go-toml"); p.FullName() != "github.com/pelletier/go-toml" {
		t.Errorf("Go module path %q", p.FullName())
	}
	for _, in := range []string{"pkg:deb/debian/glibc", "pkg:apk/alpine/curl@8.5.0-r0", "pkg:github/onlyname", "not a purl", "pkg:npm/"} {
		if _, ok := PackageOfPurl(in); ok {
			t.Errorf("PackageOfPurl(%q) should be refused", in)
		}
	}
	if got := strings.Join(PurlTypes([]string{"npm", "rubygems", "github", "wolfi", "chainguard"}), ","); got != "npm,gem,github,apk/wolfi,apk/chainguard" {
		t.Errorf("PurlTypes = %s", got)
	}
}
