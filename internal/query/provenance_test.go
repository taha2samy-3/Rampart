package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/provenance"
	"rampart/internal/query"
	"rampart/internal/store"
)

type provenanceMemory struct {
	*ingest.MemoryStore
	items   []store.BuildProvenance
	bundles map[uuid.UUID]string
	saveErr error
}

func (p *provenanceMemory) SaveBuildProvenance(_ context.Context, _ uuid.UUID, rec store.BuildProvenance, bundle string) (store.BuildProvenance, bool, error) {
	if p.saveErr != nil {
		return store.BuildProvenance{}, false, p.saveErr
	}
	for _, x := range p.items {
		if x.ApplicationID == rec.ApplicationID && x.ArtifactDigest == rec.ArtifactDigest && x.BundleSHA256 == rec.BundleSHA256 {
			return x, false, nil
		}
	}
	rec.ID, rec.VerifiedAt = uuid.New(), time.Now().UTC()
	p.items = append([]store.BuildProvenance{rec}, p.items...)
	p.bundles[rec.ID] = bundle
	return rec, true, nil
}

func (p *provenanceMemory) ListBuildProvenance(_ context.Context, _, app uuid.UUID, limit int) ([]store.BuildProvenance, error) {
	out := []store.BuildProvenance{}
	for _, x := range p.items {
		if x.ApplicationID == app && len(out) < limit {
			out = append(out, x)
		}
	}
	return out, nil
}

func (p *provenanceMemory) GetBuildProvenanceBundle(_ context.Context, _, app, id uuid.UUID) (string, error) {
	for _, x := range p.items {
		if x.ID == id && x.ApplicationID == app {
			return p.bundles[id], nil
		}
	}
	return "", store.ErrNotFound
}

// fakeVerifier records what it was asked and answers as told.
type fakeVerifier struct {
	got  provenance.Expectations
	res  *provenance.Result
	err  error
	seen []byte
}

func (f *fakeVerifier) Verify(b []byte, digest string, exp provenance.Expectations) (*provenance.Result, error) {
	f.got, f.seen = exp, b
	if f.err != nil {
		return nil, f.err
	}
	r := *f.res
	r.ArtifactDigest = digest
	return &r, nil
}

func (f *fakeVerifier) Issuers() []string { return []string{"sigstore.dev"} }

func provenanceServer(t *testing.T, app domain.ApplicationSpec, v query.ProvenanceVerifier, withStore bool) (*http.ServeMux, string, uuid.UUID, *provenanceMemory, func(auth.Role) string) {
	t.Helper()
	mem := ingest.NewMemoryStore()
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000002")
	a, err := app.ToApplication(domain.NewID(), tenantID, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.CreateApplication(context.Background(), &a); err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(mem)
	tokenFor := func(role auth.Role) string {
		tok := auth.FormatToken(tenantID, "token_"+string(role)+"_for_provenance_tests")
		authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: string(role) + "@acme.example", Role: role, CreatedAt: time.Now().UTC()})
		return tok
	}
	var pm *provenanceMemory
	var api *query.API
	if withStore {
		pm = &provenanceMemory{MemoryStore: mem, bundles: map[uuid.UUID]string{}}
		api = query.NewAPIWithAuth(pm, enrich.NewFeedStore(), authn)
	} else {
		api = query.NewAPIWithAuth(mem, enrich.NewFeedStore(), authn)
	}
	if v != nil {
		api.SetProvenanceVerifier(v)
	}
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	return mux, authn.DefaultAdminToken(tenantID), a.ID, pm, tokenFor
}

const anyDigest = "sha256:09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e"

func provBody(bundle any, digest string) string {
	b, _ := json.Marshal(map[string]any{"bundle": bundle, "artifact_digest": digest})
	return string(b)
}

// G3, D194: the real verifier, the real bundle GitHub keeps for cli/cli's release, and an application whose
// repository is cli/cli: verified, kept at L2, listed, and its bundle served back byte for byte.
func TestProvenanceUploadWithARealBundle(t *testing.T) {
	roots, err := os.ReadFile("../provenance/testdata/trusted_root.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	v, err := provenance.NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile("../provenance/testdata/gh-2.108.0-slsa.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.ApplicationSpec{DisplayName: "gh", Type: "repo", Repository: "github.com/cli/cli", Branch: "trunk"}
	mux, admin, app, pm, tokenFor := provenanceServer(t, spec, v, true)
	path := "/api/v1/applications/" + app.String() + "/provenance"

	code, out := callCodeowners(mux, tokenFor(auth.RoleMaintainer), "PUT", path, provBody(json.RawMessage(bundle), anyDigest))
	var rec store.BuildProvenance
	_ = json.Unmarshal(out, &rec)
	if code != http.StatusCreated || rec.Level != 2 || rec.ArtifactName != "gh_2.108.0_linux_amd64.tar.gz" || rec.SourceRepository != "https://github.com/cli/cli" ||
		rec.SubmittedBy == "" || rec.IssuerOrg != "sigstore.dev" || len(rec.BundleSHA256) != 64 {
		t.Fatalf("PUT: %d %s", code, out)
	}
	// the same bundle again: the same record
	if code, out = callCodeowners(mux, admin, "PUT", path, provBody(json.RawMessage(bundle), anyDigest)); code != http.StatusOK || len(pm.items) != 1 {
		t.Fatalf("again: %d %s", code, out)
	}
	// as a JSON string, as a CI step may hold it: the same bytes, so the same record
	if code, out = callCodeowners(mux, admin, "PUT", path, provBody(string(bundle), anyDigest)); code != http.StatusOK || len(pm.items) != 1 {
		t.Fatalf("as a string: %d %s", code, out)
	}
	code, out = callCodeowners(mux, tokenFor(auth.RoleViewer), "GET", path, "")
	var list query.ProvenanceList
	_ = json.Unmarshal(out, &list)
	if code != http.StatusOK || len(list.Items) != 1 || !list.Configured || strings.Join(list.Issuers, ",") != "GitHub, Inc.,sigstore.dev" {
		t.Fatalf("GET: %d %s", code, out)
	}
	code, out = callCodeowners(mux, tokenFor(auth.RoleViewer), "GET", path+"/"+rec.ID.String()+"/bundle", "")
	if code != http.StatusOK || strings.TrimSpace(string(out)) != strings.TrimSpace(string(bundle)) {
		t.Fatalf("bundle: %d %.80s", code, out)
	}
	// a viewer cannot send one
	if code, _ = callCodeowners(mux, tokenFor(auth.RoleViewer), "PUT", path, provBody(json.RawMessage(bundle), anyDigest)); code != http.StatusForbidden {
		t.Fatalf("viewer PUT: %d", code)
	}
	// another artifact: refused, nothing kept
	code, out = callCodeowners(mux, admin, "PUT", path, provBody(json.RawMessage(bundle), "sha256:"+strings.Repeat("0", 64)))
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(out), "provenance-refused") || len(pm.items) != 1 {
		t.Fatalf("another artifact: %d %s", code, out)
	}
}

// An application of another repository refuses the same, valid provenance.
func TestProvenanceOfAnotherRepositoryIsRefused(t *testing.T) {
	roots, _ := os.ReadFile("../provenance/testdata/trusted_root.jsonl")
	v, err := provenance.NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	bundle, _ := os.ReadFile("../provenance/testdata/gh-2.108.0-slsa.sigstore.json")
	spec := domain.ApplicationSpec{DisplayName: "Shop", Type: "repo", Repository: "github.com/acme/shop", Branch: "main"}
	mux, admin, app, pm, _ := provenanceServer(t, spec, v, true)
	code, out := callCodeowners(mux, admin, "PUT", "/api/v1/applications/"+app.String()+"/provenance", provBody(json.RawMessage(bundle), anyDigest))
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(out), "github.com/acme/shop") || len(pm.items) != 0 {
		t.Fatalf("%d %s", code, out)
	}
}

// The handler passes the application's expectations to the verifier: its repository only when it is a repo
// application, and its signer workflows.
func TestProvenanceExpectationsComeFromTheApplication(t *testing.T) {
	signer := "github.com/acme/build/.github/workflows/build.yml"
	fv := &fakeVerifier{res: &provenance.Result{Level: 3, SignedAt: time.Now()}}
	spec := domain.ApplicationSpec{DisplayName: "Shop", Type: "repo", Repository: "github.com/acme/shop", Branch: "main",
		Provenance: &domain.ProvenanceSpec{SignerWorkflows: []string{"https://" + signer}}}
	mux, admin, app, _, _ := provenanceServer(t, spec, fv, true)
	if code, out := callCodeowners(mux, admin, "PUT", "/api/v1/applications/"+app.String()+"/provenance", provBody(map[string]any{"mediaType": "x"}, anyDigest)); code != http.StatusCreated {
		t.Fatalf("%d %s", code, out)
	}
	if fv.got.Repository != "github.com/acme/shop" || len(fv.got.SignerWorkflows) != 1 || fv.got.SignerWorkflows[0] != signer {
		t.Fatalf("expectations: %+v", fv.got)
	}
	mux, admin, app, _, _ = provenanceServer(t, domain.ApplicationSpec{DisplayName: "Wide"}, fv, true)
	if code, _ := callCodeowners(mux, admin, "PUT", "/api/v1/applications/"+app.String()+"/provenance", provBody(map[string]any{"mediaType": "x"}, anyDigest)); code != http.StatusCreated || fv.got.Repository != "" || fv.got.SignerWorkflows != nil {
		t.Fatalf("a repository-wide application: %d %+v", code, fv.got)
	}
}

func TestProvenanceRefusals(t *testing.T) {
	fv := &fakeVerifier{res: &provenance.Result{Level: 2, SignedAt: time.Now()}}
	mux, admin, app, pm, _ := provenanceServer(t, domain.ApplicationSpec{DisplayName: "Shop"}, fv, true)
	path := "/api/v1/applications/" + app.String() + "/provenance"
	cases := []struct {
		name, method, path, body string
		code                     int
		want                     string
	}{
		{"no body", "PUT", path, "", 400, "not a provenance upload"},
		{"unknown field", "PUT", path, `{"bundle":{},"artifact_digest":"` + anyDigest + `","level":3}`, 400, "unknown field"},
		{"no bundle", "PUT", path, `{"artifact_digest":"` + anyDigest + `"}`, 400, `needs \"bundle\"`},
		{"bundle is a number", "PUT", path, `{"bundle":1,"artifact_digest":"` + anyDigest + `"}`, 400, `needs \"bundle\"`},
		{"bundle is a string of junk", "PUT", path, `{"bundle":"nope","artifact_digest":"` + anyDigest + `"}`, 400, `needs \"bundle\"`},
		{"no digest", "PUT", path, `{"bundle":{}}`, 400, "artifact_digest"},
		{"too big", "PUT", path, `{"bundle":{"x":"` + strings.Repeat("a", provenance.MaxBundleBytes+(20<<10)) + `"},"artifact_digest":"` + anyDigest + `"}`, 413, "256 KiB"},
		{"unknown application", "PUT", "/api/v1/applications/" + uuid.NewString() + "/provenance", provBody(map[string]any{}, anyDigest), 404, "Application not found"},
		{"not an id", "GET", "/api/v1/applications/nope/provenance", "", 404, "Application not found"},
		{"bad limit", "GET", path + "?limit=0", "", 400, "limit"},
		{"big limit", "GET", path + "?limit=201", "", 400, "limit"},
		{"unknown bundle", "GET", path + "/" + uuid.NewString() + "/bundle", "", 404, "Provenance not found"},
		{"bundle id not an id", "GET", path + "/nope/bundle", "", 404, "Provenance not found"},
	}
	for _, c := range cases {
		code, out := callCodeowners(mux, admin, c.method, c.path, c.body)
		if code != c.code || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: %d %.200s", c.name, code, out)
		}
	}
	// the verifier refuses: 422 with its words; the configuration is wrong: 409; neither is stored
	fv.err = fmt.Errorf("%w: built from x", provenance.ErrRefused)
	if code, out := callCodeowners(mux, admin, "PUT", path, provBody(map[string]any{}, anyDigest)); code != 422 || !strings.Contains(string(out), "built from x") {
		t.Errorf("refused: %d %s", code, out)
	}
	fv.err = errors.New("provenance.signerWorkflows: bad")
	if code, out := callCodeowners(mux, admin, "PUT", path, provBody(map[string]any{}, anyDigest)); code != 409 || !strings.Contains(string(out), "signerWorkflows") {
		t.Errorf("configuration: %d %s", code, out)
	}
	fv.err = nil
	pm.saveErr = store.ErrNotFound
	if code, _ := callCodeowners(mux, admin, "PUT", path, provBody(map[string]any{}, anyDigest)); code != 404 {
		t.Errorf("vanished application: %d", code)
	}
	pm.saveErr = errors.New("db-9 down")
	if code, out := callCodeowners(mux, admin, "PUT", path, provBody(map[string]any{}, anyDigest)); code != 500 || strings.Contains(string(out), "db-9") {
		t.Errorf("store failure: %d %s", code, out)
	}
	if len(pm.items) != 0 {
		t.Fatalf("stored: %+v", pm.items)
	}
}

// Without trusted roots nothing is verified, so nothing is stored: 503, and the list says it is not configured.
// Without a store that keeps provenance: 501.
func TestProvenanceNeedsRootsAndAStore(t *testing.T) {
	mux, admin, app, pm, _ := provenanceServer(t, domain.ApplicationSpec{DisplayName: "Shop"}, nil, true)
	path := "/api/v1/applications/" + app.String() + "/provenance"
	if code, out := callCodeowners(mux, admin, "PUT", path, provBody(map[string]any{}, anyDigest)); code != http.StatusServiceUnavailable || !strings.Contains(string(out), "trustedRoots") || len(pm.items) != 0 {
		t.Fatalf("PUT: %d %s", code, out)
	}
	code, out := callCodeowners(mux, admin, "GET", path, "")
	if code != http.StatusOK || !strings.Contains(string(out), `"configured":false`) || !strings.Contains(string(out), `"issuers":[]`) || !strings.Contains(string(out), `"items":[]`) {
		t.Fatalf("GET: %d %s", code, out)
	}
	mux, admin, app, _, _ = provenanceServer(t, domain.ApplicationSpec{DisplayName: "Shop"}, &fakeVerifier{}, false)
	if code, _ := callCodeowners(mux, admin, "GET", "/api/v1/applications/"+app.String()+"/provenance", ""); code != http.StatusNotImplemented {
		t.Fatalf("no store: %d", code)
	}
}
