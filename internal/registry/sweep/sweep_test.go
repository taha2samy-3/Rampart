package sweep

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/registry"
	"rampart/internal/store"
)

type fakeStore struct {
	policies    map[uuid.UUID][]domain.StoredPolicyObject
	packages    map[uuid.UUID][]string
	saved       map[string]store.PackageLatest
	undated     []store.PackageVersion
	dates       map[store.PackageVersion]store.VersionPublished
	types       []string
	internal    []string
	internalErr error
}

func (f *fakeStore) TenantInternalPackages(context.Context, uuid.UUID) ([]string, error) {
	return f.internal, f.internalErr
}

func (f *fakeStore) ListTenantIDs(context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	for t := range f.packages {
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeStore) ListPoliciesByKind(_ context.Context, t uuid.UUID, kind string) ([]domain.StoredPolicyObject, error) {
	if kind != domain.PackageRegistryKind {
		return nil, nil
	}
	return f.policies[t], nil
}

func (f *fakeStore) StalePackages(_ context.Context, t uuid.UUID, types []string, _ time.Time, _ int) ([]string, error) {
	f.types = types
	return f.packages[t], nil
}

func (f *fakeStore) SavePackageLatest(_ context.Context, t uuid.UUID, p store.PackageLatest) error {
	f.saved[t.String()+" "+p.PurlBase] = p
	return nil
}

func (f *fakeStore) PackagesLatest(_ context.Context, t uuid.UUID, purlBases []string) (map[string]store.PackageLatest, error) {
	out := map[string]store.PackageLatest{}
	for _, pb := range purlBases {
		if p, ok := f.saved[t.String()+" "+pb]; ok {
			out[pb] = p
		}
	}
	return out, nil
}

func (f *fakeStore) UndatedVersions(_ context.Context, _ uuid.UUID, types []string, _ time.Time, _ int) ([]store.PackageVersion, error) {
	f.types = types
	return f.undated, nil
}

func (f *fakeStore) SaveVersionsPublished(_ context.Context, _ uuid.UUID, rows []store.VersionPublished) error {
	if f.dates == nil {
		f.dates = map[store.PackageVersion]store.VersionPublished{}
	}
	for _, r := range rows {
		f.dates[r.PackageVersion] = r
	}
	return nil
}

type fakeSecrets map[string]string

func (f fakeSecrets) GetSecretMaterial(_ context.Context, _ uuid.UUID, key string) ([]byte, error) {
	if v, ok := f[key]; ok {
		return []byte(v), nil
	}
	return nil, io.EOF
}

func policy(origin, ns, name string, spec map[string]any) domain.StoredPolicyObject {
	b, _ := json.Marshal(spec)
	return domain.StoredPolicyObject{Origin: origin, Namespace: ns, Name: name, Spec: b, InForce: true}
}

// One tenant declares a public npm registry and an internal one for @acme/*, with Basic credentials from its
// Secret. The internal package is asked of the internal registry only, with the credentials; the public package of
// the public one, without them; nothing reaches a registry for a tenant that declares none.
func TestSweep_PrivateAndPublicRegistries(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, "public "+r.URL.EscapedPath()+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.EscapedPath() {
		case "/-/package/lodash/dist-tags":
			_, _ = io.WriteString(w, `{"latest":"4.17.21"}`)
		case "/-/package/broken/dist-tags":
			w.WriteHeader(http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer public.Close()
	internal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, "internal "+r.URL.EscapedPath()+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		if u, p, ok := r.BasicAuth(); !ok || u != "ci" || p != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.EscapedPath() == "/-/package/@acme%2Fcore/dist-tags" {
			_, _ = io.WriteString(w, `{"latest":"2.3.0"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer internal.Close()

	acme, empty := uuid.New(), uuid.New()
	st := &fakeStore{
		policies: map[uuid.UUID][]domain.StoredPolicyObject{acme: {
			policy("cluster", "", "npmjs", map[string]any{"ecosystem": "npm", "url": public.URL, "cacheValidity": "12h"}),
			policy("tenant", "acme-ns", "nexus", map[string]any{"ecosystem": "npm", "url": internal.URL, "internal": true,
				"packages": []string{"@acme/*"}, "credentialsSecretRef": map[string]any{"name": "nexus-creds"}}),
			policy("tenant", "acme-ns", "no-creds-yet", map[string]any{"ecosystem": "pypi", "url": internal.URL,
				"credentialsSecretRef": map[string]any{"name": "missing"}}),
		}},
		packages: map[uuid.UUID][]string{
			acme:  {"pkg:npm/lodash", "pkg:npm/%40acme/core", "pkg:npm/%40acme/gone", "pkg:npm/broken", "pkg:npm/acme-billing"},
			empty: {"pkg:npm/lodash"},
		},
		saved: map[string]store.PackageLatest{},
		// acme-billing is not under @acme/*, the internal registry's own list, but the tenant marks it internal: it
		// must not be asked of the public registry either.
		internal: []string{"pkg:npm/acme-billing"},
	}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	s := &Sweeper{
		Store: st,
		Secrets: fakeSecrets{
			domain.PackageRegistrySecretStorageKey("acme-ns", "nexus", "username"): "ci",
			domain.PackageRegistrySecretStorageKey("acme-ns", "nexus", "password"): "s3cret",
		},
		Resolver: registry.NewResolver(),
		Client:   func(uuid.UUID) *http.Client { return public.Client() }, // both test servers share the test CA
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:      func() time.Time { return now },
	}
	// The two servers have different certificates; trust both.
	pool := public.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(internal.Certificate())
	// Generous limits so the test does not wait on the rate limiter.
	for i := range st.policies[acme] {
		var m map[string]any
		_ = json.Unmarshal(st.policies[acme][i].Spec, &m)
		m["rateLimitPerMinute"] = 6000
		st.policies[acme][i].Spec, _ = json.Marshal(m)
	}

	if n, err := s.Tenant(context.Background(), empty); err != nil || n != 0 {
		t.Fatalf("a tenant without registries: n=%d err=%v", n, err)
	}
	if len(hits) != 0 {
		t.Fatalf("a tenant without registries reached a registry: %v", hits)
	}

	regs, err := s.Registries(context.Background(), acme)
	if err != nil || len(regs) != 2 {
		t.Fatalf("the registry whose Secret is not synced must be left out: %+v %v", regs, err)
	}
	if n, err := s.Tenant(context.Background(), acme); err != nil || n != 5 {
		t.Fatalf("Tenant: n=%d err=%v", n, err)
	}
	if strings.Join(st.types, ",") != "npm" {
		t.Fatalf("only the declared ecosystems are selected, got %v", st.types)
	}

	get := func(pb string) store.PackageLatest { return st.saved[acme.String()+" "+pb] }
	if l := get("pkg:npm/lodash"); l.LatestVersion != "4.17.21" || l.Registry != "cluster/npmjs" || !l.ExpiresAt.Equal(now.Add(12*time.Hour)) || l.Error != "" {
		t.Fatalf("lodash: %+v", l)
	}
	if l := get("pkg:npm/%40acme/core"); l.LatestVersion != "2.3.0" || l.Registry != "acme-ns/nexus" {
		t.Fatalf("@acme/core: %+v", l)
	}
	if l := get("pkg:npm/%40acme/gone"); l.Error != "no declared registry has this package" || l.LatestVersion != "" {
		t.Fatalf("@acme/gone: %+v", l)
	}
	if l := get("pkg:npm/broken"); !strings.Contains(l.Error, "HTTP 502") || !l.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("broken: %+v", l)
	}
	if l := get("pkg:npm/acme-billing"); l.LatestVersion != "" || !strings.Contains(l.Error, "no npm registry may be asked") {
		t.Fatalf("acme-billing, internal to the tenant, owned by no internal registry: %+v", l)
	}
	for _, h := range hits {
		if strings.HasPrefix(h, "public") && strings.Contains(h, "acme") {
			t.Fatalf("an internal package name reached the public registry: %s", h)
		}
		if strings.HasPrefix(h, "public") && !strings.HasSuffix(h, "auth=") {
			t.Fatalf("credentials reached the public registry: %s", h)
		}
		if strings.HasPrefix(h, "internal") && !strings.Contains(h, "auth=Basic ") {
			t.Fatalf("the internal registry was asked without its credentials: %s", h)
		}
	}
}

// When the tenant's internal packages cannot be read, nothing is asked.
func TestSweep_InternalListUnreadableAsksNothing(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	tn := uuid.New()
	st := &fakeStore{
		policies:    map[uuid.UUID][]domain.StoredPolicyObject{tn: {policy("cluster", "", "npmjs", map[string]any{"ecosystem": "npm", "url": srv.URL})}},
		packages:    map[uuid.UUID][]string{tn: {"pkg:npm/lodash"}},
		saved:       map[string]store.PackageLatest{},
		internalErr: io.ErrUnexpectedEOF,
	}
	s := &Sweeper{Store: st, Resolver: registry.NewResolver(), Client: func(uuid.UUID) *http.Client { return srv.Client() },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := s.Tenant(context.Background(), tn); err == nil || hit || len(st.saved) != 0 {
		t.Fatalf("expected an error and no request: err=%v hit=%v saved=%v", err, hit, st.saved)
	}
}

// The dates of the installed versions (D222): one request for the versions of an npm package, a date once known has no next try, a
// failure is tried again after an hour, a version without a date when the cache expires, and an internal name stays inside.
func TestSweep_WhenTheInstalledVersionsWerePublished(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.EscapedPath())
		mu.Unlock()
		switch r.URL.EscapedPath() {
		case "/lodash":
			_, _ = io.WriteString(w, `{"time":{"4.17.20":"2020-08-13T16:53:54.152Z","4.17.21":"2021-02-20T15:42:16.891Z"}}`)
		case "/broken":
			w.WriteHeader(http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer public.Close()
	tn := uuid.New()
	v := func(name, version string) store.PackageVersion {
		return store.PackageVersion{PurlBase: "pkg:npm/" + name, Version: version}
	}
	st := &fakeStore{
		policies: map[uuid.UUID][]domain.StoredPolicyObject{tn: {policy("cluster", "", "npmjs", map[string]any{"ecosystem": "npm", "url": public.URL, "cacheValidity": "12h", "rateLimitPerMinute": 6000})}},
		saved:    map[string]store.PackageLatest{},
		undated:  []store.PackageVersion{v("acme-billing", "1.0.0"), v("broken", "1.0.0"), v("lodash", "4.17.20"), v("lodash", "4.17.21"), v("lodash", "9.9.9"), v("missing", "1.0.0")},
		internal: []string{"pkg:npm/acme-billing"},
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	s := &Sweeper{Store: st, Resolver: registry.NewResolver(), Client: func(uuid.UUID) *http.Client { return public.Client() },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	if n, err := s.Tenant(context.Background(), tn); err != nil || n != 6 {
		t.Fatalf("asked about %d, %v", n, err)
	}
	if got := strings.Join(hits, " "); got != "/broken /lodash /missing" {
		t.Errorf("one request for each package, and none for an internal one: %s", got)
	}
	for ver, want := range map[store.PackageVersion]struct {
		date, err string
		next      time.Duration
	}{
		v("lodash", "4.17.20"):     {"2020-08-13", "", 12 * time.Hour},
		v("lodash", "4.17.21"):     {"2021-02-20", "", 12 * time.Hour},
		v("lodash", "9.9.9"):       {"", "", 12 * time.Hour},
		v("missing", "1.0.0"):      {"", "", 12 * time.Hour},
		v("broken", "1.0.0"):       {"", "HTTP 502", time.Hour},
		v("acme-billing", "1.0.0"): {"", "no npm registry may be asked", time.Hour},
	} {
		got, ok := st.dates[ver]
		date := ""
		if got.PublishedAt != nil {
			date = got.PublishedAt.Format("2006-01-02")
		}
		if !ok || date != want.date || (want.err == "") != (got.Error == "") || !strings.Contains(got.Error, want.err) || !got.ExpiresAt.Equal(now.Add(want.next)) {
			t.Errorf("%v: %+v, want %+v", ver, got, want)
		}
	}
}

func TestSweep_GitHubSHAResolutionAndRateLimitShortCircuit(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	resetAt := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second)

	t.Run("sha resolution", func(t *testing.T) {
		hits = nil
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, r.URL.Path)
			mu.Unlock()
			switch r.URL.Path {
			case "/repos/actions/checkout/releases/latest":
				_, _ = io.WriteString(w, `{"tag_name":"v4.2.2","published_at":"2024-11-01T12:00:00Z"}`)
			case "/repos/actions/checkout/git/ref/tags/v4.2.2":
				_, _ = io.WriteString(w, `{"object":{"type":"commit","sha":"11bd71901bb5b14a51823b1670d0081c744f12a0"}}`)
			case "/repos/actions/checkout/tags":
				_, _ = io.WriteString(w, `[{"name":"v4.1.0","commit":{"sha":"a81bbbf8298c0fa03ea29cdc473d45769f953675"}}]`)
			case "/repos/actions/checkout/compare/a81bbbf...11bd71901bb5b14a51823b1670d0081c744f12a0":
				_, _ = io.WriteString(w, `{"status":"ahead","ahead_by":12,"behind_by":0,"base_commit":{"commit":{"committer":{"date":"2024-06-01T10:00:00Z"}}}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		tn := uuid.New()
		cur := store.PackageVersion{PurlBase: "pkg:github/actions/checkout", Version: "11bd719"}
		old := store.PackageVersion{PurlBase: "pkg:github/actions/checkout", Version: "a81bbbf"}
		st := &fakeStore{
			policies: map[uuid.UUID][]domain.StoredPolicyObject{tn: {policy("cluster", "", "gh", map[string]any{"ecosystem": "github", "url": srv.URL, "rateLimitPerMinute": 6000})}},
			packages: map[uuid.UUID][]string{tn: {"pkg:github/actions/checkout"}},
			saved:    map[string]store.PackageLatest{},
			undated:  []store.PackageVersion{cur, old},
		}
		now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
		s := &Sweeper{Store: st, Resolver: registry.NewResolver(), Client: func(uuid.UUID) *http.Client { return srv.Client() },
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
		if n, err := s.Tenant(context.Background(), tn); err != nil || n != 3 {
			t.Fatalf("Tenant: n=%d err=%v", n, err)
		}
		pl := st.saved[tn.String()+" pkg:github/actions/checkout"]
		if pl.LatestVersion != "v4.2.2" || pl.LatestCommit != "11bd71901bb5b14a51823b1670d0081c744f12a0" {
			t.Fatalf("package_latest: %+v", pl)
		}
		if got := st.dates[cur]; got.ResolvedTag != "v4.2.2" || got.CompareStatus != "identical" || got.BehindBy == nil || *got.BehindBy != 0 || got.ComparedAgainst != "v4.2.2@11bd71901bb5b14a51823b1670d0081c744f12a0" {
			t.Fatalf("current sha row: %+v", got)
		}
		if got := st.dates[old]; got.ResolvedTag != "v4.1.0" || got.CompareStatus != "behind" || got.BehindBy == nil || *got.BehindBy != 12 || got.ComparedAgainst != "v4.2.2@11bd71901bb5b14a51823b1670d0081c744f12a0" || got.PublishedAt == nil {
			t.Fatalf("old sha row: %+v", got)
		}
	})

	t.Run("rate limit short circuits remaining packages", func(t *testing.T) {
		hits = nil
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, r.URL.Path)
			mu.Unlock()
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetAt.Unix(), 10))
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		tn := uuid.New()
		st := &fakeStore{
			policies: map[uuid.UUID][]domain.StoredPolicyObject{tn: {policy("cluster", "", "gh", map[string]any{"ecosystem": "github", "url": srv.URL, "rateLimitPerMinute": 6000})}},
			packages: map[uuid.UUID][]string{tn: {"pkg:github/actions/a", "pkg:github/actions/b", "pkg:github/actions/c"}},
			saved:    map[string]store.PackageLatest{},
		}
		s := &Sweeper{Store: st, Resolver: registry.NewResolver(), Client: func(uuid.UUID) *http.Client { return srv.Client() },
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		if _, err := s.Tenant(context.Background(), tn); err != nil {
			t.Fatalf("Tenant: %v", err)
		}
		mu.Lock()
		gotHits := append([]string(nil), hits...)
		mu.Unlock()
		if len(gotHits) != 1 {
			t.Fatalf("must stop hitting rate-limited registry after first 403, got %v", gotHits)
		}
		for _, pb := range []string{"pkg:github/actions/a", "pkg:github/actions/b", "pkg:github/actions/c"} {
			row := st.saved[tn.String()+" "+pb]
			if !row.ExpiresAt.Equal(resetAt) || !strings.Contains(row.Error, "rate limited") {
				t.Fatalf("%s: expected resetAt=%v and rate limited error, got %+v", pb, resetAt, row)
			}
		}
	})
}
