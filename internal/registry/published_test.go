package registry

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// The testdata/published-* are the public registries' real answers of 2026-12-23, trimmed to the fields read.
func TestPublished_ReadsTheRealAnswers(t *testing.T) {
	fast := func(r Registry) Registry { r.RateLimitPerMinute = 60000; return r }
	for _, tc := range []struct {
		name    string
		pkg     Package
		routes  map[string]route
		index   bool
		version string
		want    string
	}{
		{"npm", Package{Ecosystem: "npm", Namespace: "", Name: "lodash"}, map[string]route{"/lodash": {body: fixture(t, "published-npm-lodash.json")}}, false, "4.17.20", "2020-08-13T16:53:54.152Z"},
		{"pypi takes the first file", Package{Ecosystem: "pypi", Namespace: "", Name: "Requests"}, map[string]route{"/pypi/requests/2.31.0/json": {body: fixture(t, "published-pypi-requests.json")}}, false, "2.31.0", "2023-05-22T15:12:42.31379Z"},
		{"maven", Package{Ecosystem: "maven", Namespace: "org.apache.logging.log4j", Name: "log4j-core"}, map[string]route{"HEAD /org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom": {headers: map[string]string{"Last-Modified": "Sun, 07 Mar 2021 05:12:33 GMT"}}}, false, "2.14.1", "2021-03-07T05:12:33Z"},
		{"go", Package{Ecosystem: "golang", Namespace: "github.com/pkg", Name: "errors"}, map[string]route{"/github.com/pkg/errors/@v/v0.9.1.info": {body: fixture(t, "published-go-errors.json")}}, false, "v0.9.1", "2020-01-14T19:47:44Z"},
		{"go escapes capitals", Package{Ecosystem: "golang", Namespace: "github.com/Azure", Name: "sdk"}, map[string]route{"/github.com/!azure/sdk/@v/v1.0.0-!r!c1.info": {body: fixture(t, "published-go-errors.json")}}, false, "v1.0.0-RC1", "2020-01-14T19:47:44Z"},
		{"cargo", Package{Ecosystem: "cargo", Namespace: "", Name: "serde"}, map[string]route{"/api/v1/crates/serde/1.0.190": {body: fixture(t, "published-cargo-serde.json")}}, false, "1.0.190", "2023-10-26T03:05:46.070043Z"},
		{"gem", Package{Ecosystem: "rubygems", Namespace: "", Name: "rails"}, map[string]route{"/api/v2/rubygems/rails/versions/7.0.4.json": {body: fixture(t, "published-gem-rails.json")}}, false, "7.0.4", "2022-09-09T18:42:56.698Z"},
		{"gem built for a platform", Package{Ecosystem: "rubygems", Namespace: "", Name: "rails"}, map[string]route{"/api/v2/rubygems/rails/versions/7.0.4.json": {body: fixture(t, "published-gem-rails.json")}}, false, "7.0.4-x86_64-linux", "2022-09-09T18:42:56.698Z"},
		{"nuget through its service index", Package{Ecosystem: "nuget", Namespace: "", Name: "Newtonsoft.Json"}, map[string]route{"/reg-gz/newtonsoft.json/12.0.3.json": {body: fixture(t, "published-nuget-newtonsoft.json")}}, true, "12.0.3", "2019-11-09T01:27:30.723Z"},
		{"nuget with build metadata", Package{Ecosystem: "nuget", Namespace: "", Name: "Newtonsoft.Json"}, map[string]route{"/reg-gz/newtonsoft.json/12.0.3.json": {body: fixture(t, "published-nuget-newtonsoft.json")}}, true, "12.0.3+7c3d7f8", "2019-11-09T01:27:30.723Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, tc.routes)
			reg := fast(Registry{Key: "cluster/r", Ecosystem: tc.pkg.Ecosystem, URL: f.URL})
			if tc.index {
				body := strings.ReplaceAll(fixture(t, "published-nuget-index.json"), "https://api.nuget.org/v3/registration5-gz-semver2/", f.URL+"/reg-gz/")
				body = strings.ReplaceAll(body, "https://api.nuget.org/v3/registration5-semver1/", f.URL+"/reg/")
				f.routes["/v3/index.json"] = route{body: body}
				reg.URL += "/v3/index.json"
			}
			got, err := NewResolver().Published(context.Background(), http.DefaultClient, []Registry{reg}, tc.pkg, []string{tc.version, "0.0.0-none"})
			if err != nil {
				t.Fatalf("%v; asked %v", err, f.asked())
			}
			want, _ := time.Parse(time.RFC3339, tc.want)
			if len(got) != 1 || !got[tc.version].Equal(want) {
				t.Errorf("got %v, want only %s at %s; asked %v", got, tc.version, tc.want, f.asked())
			}
			if tc.index && !slices.ContainsFunc(f.asked(), func(p string) bool { return strings.HasPrefix(p, "GET /reg-gz/") }) {
				t.Errorf("expected 3.6.0 registration endpoint to be preferred; asked %v", f.asked())
			}
		})
	}
	t.Run("nuget legacy fallback when 3.6.0 absent", func(t *testing.T) {
		f := newFake(t, map[string]route{"/reg/newtonsoft.json/12.0.3.json": {body: fixture(t, "published-nuget-newtonsoft.json")}})
		f.routes["/v3/index.json"] = route{body: `{"resources":[{"@id":"` + f.URL + `/reg/","@type":"RegistrationsBaseUrl"}]}`}
		reg := fast(Registry{Key: "cluster/r", Ecosystem: "nuget", URL: f.URL + "/v3/index.json"})
		got, err := NewResolver().Published(context.Background(), http.DefaultClient, []Registry{reg}, Package{Ecosystem: "nuget", Name: "Newtonsoft.Json"}, []string{"12.0.3"})
		if err != nil || len(got) != 1 {
			t.Fatalf("legacy fallback failed: %v %v; asked %v", got, err, f.asked())
		}
	})
	t.Run("nuget authenticated feed skips HTTP 3.6.0 and uses HTTPS legacy", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v3/index.json":
				_, _ = w.Write([]byte(`{"resources":[{"@id":"http://insecure.example/reg-gz/","@type":"RegistrationsBaseUrl/3.6.0"},{"@id":"https://` + r.Host + `/reg/","@type":"RegistrationsBaseUrl"}]}`))
			case "/reg/newtonsoft.json/12.0.3.json":
				_, _ = w.Write([]byte(fixture(t, "published-nuget-newtonsoft.json")))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		reg := fast(Registry{Key: "auth", Ecosystem: "nuget", URL: srv.URL + "/v3/index.json", Token: "secret-tok"})
		got, err := NewResolver().Published(context.Background(), srv.Client(), []Registry{reg}, Package{Ecosystem: "nuget", Name: "Newtonsoft.Json"}, []string{"12.0.3"})
		if err != nil || len(got) != 1 {
			t.Fatalf("authenticated HTTPS fallback failed: %v %v", got, err)
		}
	})
}

func TestPublished_WhatIsNotKnownIsLeftOut(t *testing.T) {
	ask := func(reg Registry, p Package, routes map[string]route, versions ...string) (map[string]time.Time, *fakeRegistry, error) {
		f := newFake(t, routes)
		reg.Key, reg.Ecosystem, reg.URL, reg.RateLimitPerMinute = "cluster/r", p.Ecosystem, f.URL+reg.URL, 60000
		got, err := NewResolver().Published(context.Background(), http.DefaultClient, []Registry{reg}, p, versions)
		return got, f, err
	}
	nuget := Package{Ecosystem: "nuget", Namespace: "", Name: "A"}
	index := func(f string) string {
		return `{"resources":[{"@id":"` + f + `","@type":"RegistrationsBaseUrl"}]}`
	}
	for name, tc := range map[string]struct {
		reg     Registry
		pkg     Package
		routes  map[string]route
		version string
		asked   int // -1: any
	}{
		"a package it does not have":           {Registry{}, Package{Ecosystem: "npm", Namespace: "", Name: "gone"}, nil, "1.0.0", 1},
		"an unpublished npm package":           {Registry{}, Package{Ecosystem: "npm", Namespace: "", Name: "a"}, map[string]route{"/a": {body: `{"time":{"unpublished":{"time":"2020-01-01T00:00:00Z"},"created":"2019-01-01T00:00:00Z"}}`}}, "unpublished", 1},
		"a POM without Last-Modified":          {Registry{}, Package{Ecosystem: "maven", Namespace: "g", Name: "a"}, map[string]route{"HEAD /g/a/1/a-1.pom": {}}, "1", 1},
		"a POM dated at the epoch":             {Registry{}, Package{Ecosystem: "maven", Namespace: "g", Name: "a"}, map[string]route{"HEAD /g/a/1/a-1.pom": {headers: map[string]string{"Last-Modified": "Thu, 01 Jan 1970 00:00:00 GMT"}}}, "1", 1},
		"the Go standard library is not asked": {Registry{}, Package{Ecosystem: "golang", Namespace: "", Name: "stdlib"}, nil, "1.22.0", 0},
		"a flat container has no dates":        {Registry{URL: "/flat"}, nuget, nil, "1.0.0", 0},
		"a PyPI version without files":         {Registry{}, Package{Ecosystem: "pypi", Namespace: "", Name: "a"}, map[string]route{"/pypi/a/1/json": {body: `{"urls":[]}`}}, "1", 1},
	} {
		got, f, err := ask(tc.reg, tc.pkg, tc.routes, tc.version)
		if err != nil || len(got) != 0 || len(f.asked()) != tc.asked {
			t.Errorf("%s: %v %v, asked %v", name, got, err, f.asked())
		}
	}

	// NuGet gives 1900 for a version that its owner unlisted.
	f := newFake(t, map[string]route{"/reg/a/1.0.0.json": {body: `{"listed":false,"published":"1900-01-01T00:00:00+00:00"}`}})
	f.routes["/index.json"] = route{body: index(f.URL + "/reg/")}
	got, err := NewResolver().Published(context.Background(), http.DefaultClient, []Registry{{Key: "r", Ecosystem: "nuget", URL: f.URL + "/index.json", RateLimitPerMinute: 60000}}, nuget, []string{"1.0.0", "1.0.0+build"})
	if err != nil || len(got) != 0 {
		t.Errorf("unlisted: %v %v", got, err)
	}
	if n := len(f.asked()); n != 3 {
		t.Errorf("the service index is read once for a package: %v", f.asked())
	}
}

func TestPublished_AsksTheNextRegistryForWhatIsMissing(t *testing.T) {
	at := func(d string) string { return `{"time":{` + d + `}}` }
	first := newFake(t, map[string]route{"/a": {body: at(`"1.0.0":"2020-01-01T00:00:00Z","2.0.0":"2021-01-01T00:00:00Z"`)}})
	second := newFake(t, map[string]route{"/a": {body: at(`"1.0.0":"1999-01-01T00:00:00Z","3.0.0":"2022-01-01T00:00:00Z"`)}})
	down := newFake(t, map[string]route{"/a": {status: 500}})
	reg := func(f *fakeRegistry, key string, order int) Registry {
		return Registry{Key: key, Ecosystem: "npm", URL: f.URL, Order: order, RateLimitPerMinute: 60000, Username: "u-" + key, Password: "p"}
	}
	r := NewResolver()
	years := func(m map[string]time.Time) string {
		var out []string
		for _, k := range slices.Sorted(maps.Keys(m)) {
			out = append(out, k+"="+m[k].Format("2006"))
		}
		return strings.Join(out, " ")
	}

	got, err := r.Published(context.Background(), http.DefaultClient, []Registry{reg(second, "b", 2), reg(first, "a", 1)}, Package{Ecosystem: "npm", Namespace: "", Name: "a"}, []string{"1.0.0", "2.0.0", "3.0.0", "9.0.0"})
	if err != nil || years(got) != "1.0.0=2020 2.0.0=2021 3.0.0=2022" {
		t.Errorf("the first answer is kept and the rest asked of the next: %s %v", years(got), err)
	}
	got, err = r.Published(context.Background(), http.DefaultClient, []Registry{reg(first, "a", 1), reg(second, "b", 2)}, Package{Ecosystem: "npm", Namespace: "", Name: "a"}, []string{"1.0.0"})
	if err != nil || years(got) != "1.0.0=2020" || len(second.asked()) != 1 {
		t.Errorf("nothing is asked of the next when nothing is missing: %s %v, asked %v", years(got), err, second.asked())
	}
	got, err = r.Published(context.Background(), http.DefaultClient, []Registry{reg(down, "a", 1), reg(second, "b", 2)}, Package{Ecosystem: "npm", Namespace: "", Name: "a"}, []string{"3.0.0", "9.0.0"})
	if err == nil || years(got) != "3.0.0=2022" || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), "u-a") {
		t.Errorf("a failure is told with what was found: %s %v", years(got), err)
	}
	if got, err = r.Published(context.Background(), http.DefaultClient, []Registry{reg(down, "a", 1), reg(second, "b", 2)}, Package{Ecosystem: "npm", Namespace: "", Name: "a"}, []string{"3.0.0"}); err != nil || len(got) != 1 {
		t.Errorf("a failure does not matter once every version is known: %v %v", got, err)
	}

	var internalAuth []string
	internalSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/@acme%2Fcore" {
			http.NotFound(w, r)
			return
		}
		internalAuth = append(internalAuth, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(at(`"1.0.0":"2023-01-01T00:00:00Z"`)))
	}))
	defer internalSrv.Close()
	own := Registry{Key: "own", Ecosystem: "npm", URL: internalSrv.URL, Order: 1, RateLimitPerMinute: 60000, Username: "u-own", Password: "p", Internal: true, Packages: []string{"@acme/*"}}
	before := len(first.asked())
	got, err = r.Published(context.Background(), internalSrv.Client(), []Registry{own, reg(first, "a", 0)}, Package{Ecosystem: "npm", Namespace: "@acme", Name: "core"}, []string{"1.0.0", "2.0.0"})
	if err != nil || years(got) != "1.0.0=2023" || len(first.asked()) != before {
		t.Errorf("an internal package is asked of its own registry only: %s %v", years(got), err)
	}
	if len(internalAuth) == 0 || !strings.HasPrefix(internalAuth[0], "Basic ") {
		t.Errorf("the registry's credentials are sent: %v", internalAuth)
	}
	if _, err = r.Published(context.Background(), http.DefaultClient, []Registry{own}, Package{Ecosystem: "npm", Namespace: "", Name: "a"}, []string{"1.0.0"}); err == nil {
		t.Error("a package that no registry may be asked about is refused")
	}
}

// The rate limit of a registry holds for each version that is asked about, not for each package.
func TestPublished_WaitsBeforeEveryRequest(t *testing.T) {
	waits, asked := 0, 0
	one := func(context.Context, *fetcher, Package, string) (time.Time, error) {
		asked++
		return time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), nil
	}
	f := &fetcher{wait: func(context.Context) error { waits++; return nil }}
	got, err := each(one)(context.Background(), f, Package{}, []string{"1", "2", "3"})
	if err != nil || len(got) != 3 || waits != 2 {
		t.Errorf("%d dates after %d waits, %v; want 3 and 2, the resolver waited for the first", len(got), waits, err)
	}
	asked = 0
	f.wait = func(context.Context) error { return context.Canceled }
	if _, err := each(one)(context.Background(), f, Package{}, []string{"1", "2"}); err == nil || asked != 1 {
		t.Errorf("%d requests and %v after the wait was cancelled", asked, err)
	}
}
