package sweep

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
