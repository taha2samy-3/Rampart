package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/provenance"
	"rampart/internal/query"
	"rampart/internal/store"
)

const ghTarballDigest = "sha256:09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e"

// G3, D194 on PostgreSQL: CI sends the real provenance GitHub keeps for cli/cli's release; the application is cli/cli
// and trusts the workflow that signed it, so it is kept at Build L3; the same bundle again is the same record; the
// SLSA Build track reads the newest record; another tenant sees and writes nothing.
func TestBuildProvenance_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	spec := domain.ApplicationSpec{DisplayName: "gh", Type: "repo", Repository: "github.com/cli/cli", Branch: "trunk",
		Provenance: &domain.ProvenanceSpec{SignerWorkflows: []string{"github.com/cli/cli/.github/workflows/deployment.yml"}}}
	app, err := spec.ToApplication(uuid.New(), h.tenant, "gh")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.sys.SaveApplication(ctx, app); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.GetApplication(ctx, h.tenant, app.ID); got == nil || strings.Join(got.ProvenanceSigners, ",") != "github.com/cli/cli/.github/workflows/deployment.yml" {
		t.Fatalf("signer workflows not kept: %+v", got)
	}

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
	authn := auth.NewAuthenticatorWithStore(h.store)
	api := query.NewAPIWithAuth(h.store, enrich.NewFeedStore(), authn)
	api.SetProvenanceVerifier(v)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(token, method, path, body string) (int, []byte) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	ci := h.tokenFor(auth.RoleMaintainer, "ci@acme.example")
	viewer := h.tokenFor(auth.RoleViewer, "viewer@acme.example")
	path := "/api/v1/applications/" + app.ID.String() + "/provenance"
	body, _ := json.Marshal(map[string]any{"bundle": json.RawMessage(bundle), "artifact_digest": ghTarballDigest})

	code, out := do(ci, "PUT", path, string(body))
	var rec store.BuildProvenance
	_ = json.Unmarshal(out, &rec)
	if code != http.StatusCreated || rec.Level != 3 || rec.SourceDigest != "2f28d66fec4786d7e0fe6e549407932b73435b81" || rec.SubmittedBy == "" {
		t.Fatalf("PUT: %d %s", code, out)
	}
	if code, out = do(ci, "PUT", path, string(body)); code != http.StatusOK {
		t.Fatalf("again: %d %s", code, out)
	}
	code, out = do(viewer, "GET", path+"/"+rec.ID.String()+"/bundle", "")
	if code != http.StatusOK || strings.TrimSpace(string(out)) != strings.TrimSpace(string(bundle)) {
		t.Fatalf("bundle: %d", code)
	}
	if items, err := h.store.ListBuildProvenance(ctx, h.tenant, app.ID, 10); err != nil || len(items) != 1 || items[0].ID != rec.ID {
		t.Fatalf("list: %+v %v", items, err)
	}

	// The compliance view reads the newest record in its window. A newer build reached only L2.
	fresh := store.BuildProvenance{ApplicationID: app.ID, BundleSHA256: strings.Repeat("b", 64), ArtifactDigest: "sha256:" + strings.Repeat("c", 64),
		Level: 2, LevelReason: "hosted", BuildType: provenance.BuildTypeGitHubWorkflow, Builder: "https://github.com/cli/cli/.github/workflows/x.yml@refs/heads/trunk",
		SourceRepository: "https://github.com/cli/cli", IssuerOrg: "sigstore.dev", SignedAt: time.Now().UTC().Add(-time.Minute)}
	if _, created, err := h.store.SaveBuildProvenance(ctx, h.tenant, fresh, "{}"); err != nil || !created {
		t.Fatalf("fresh: %v %v", created, err)
	}
	code, st := getJSON[query.TaxonomyStatus](t, h, viewer, "/api/v1/taxonomies/slsa-build-1.2/status?application="+app.ID.String())
	if code != http.StatusOK || len(st.Controls) != 3 {
		t.Fatalf("status: %d %+v", code, st)
	}
	want := map[string]string{"Build L1": "clear", "Build L2": "clear", "Build L3": "open"}
	for _, c := range st.Controls {
		if c.Status != want[c.ID] || c.AssessedApps != 1 || c.Open != 0 {
			t.Errorf("%s = %s assessed %d open %d (%s)", c.ID, c.Status, c.AssessedApps, c.Open, c.Reason)
		}
	}

	// LatestBuildLevels: the newest per application, within the window, for the applications asked about.
	levels, err := h.store.LatestBuildLevels(ctx, h.tenant, nil, time.Now().Add(-time.Hour))
	if err != nil || levels[app.ID].Level != 2 || levels[app.ID].ArtifactDigest != fresh.ArtifactDigest {
		t.Fatalf("latest: %+v %v", levels, err)
	}
	if levels, _ := h.store.LatestBuildLevels(ctx, h.tenant, []uuid.UUID{uuid.New()}, time.Time{}); len(levels) != 0 {
		t.Fatalf("another application: %+v", levels)
	}
	if levels, _ := h.store.LatestBuildLevels(ctx, h.tenant, nil, time.Now().Add(time.Hour)); len(levels) != 0 {
		t.Fatalf("outside the window: %+v", levels)
	}

	// Another tenant: reads nothing, writes nothing for this application.
	other := &domain.Tenant{ID: uuid.New(), Slug: "pv-" + uuid.NewString()[:8], DisplayName: "Other", CreatedAt: time.Now().UTC()}
	if err := h.sys.CreateTenant(ctx, other); err != nil {
		t.Fatal(err)
	}
	if items, err := h.store.ListBuildProvenance(ctx, other.ID, app.ID, 10); err != nil || len(items) != 0 {
		t.Fatalf("another tenant listed: %+v %v", items, err)
	}
	if _, err := h.store.GetBuildProvenanceBundle(ctx, other.ID, app.ID, rec.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another tenant read the bundle: %v", err)
	}
	if levels, _ := h.store.LatestBuildLevels(ctx, other.ID, nil, time.Time{}); len(levels) != 0 {
		t.Fatalf("another tenant's levels: %+v", levels)
	}
	if _, _, err := h.store.SaveBuildProvenance(ctx, other.ID, fresh, "{}"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another tenant wrote provenance for an application it does not have: %v", err)
	}

	// The database refuses what verification never makes.
	for name, bad := range map[string]func(p *store.BuildProvenance){
		"level 4":      func(p *store.BuildProvenance) { p.Level = 4 },
		"level 0":      func(p *store.BuildProvenance) { p.Level = 0 },
		"a bad digest": func(p *store.BuildProvenance) { p.ArtifactDigest = "sha512:abc" },
		"a bad hash":   func(p *store.BuildProvenance) { p.BundleSHA256 = "XYZ" },
	} {
		p := fresh
		p.BundleSHA256 = strings.Repeat("d", 64)
		bad(&p)
		if _, _, err := h.store.SaveBuildProvenance(ctx, h.tenant, p, "{}"); err == nil {
			t.Errorf("%s was stored", name)
		}
	}
}
