package query_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// historyStore answers the SBOM history reads and records what the handlers asked for.
type historyStore struct {
	*ingest.MemoryStore
	gotTrack, gotBase string
	gotApp            uuid.UUID
	gotFrom, gotTo    uuid.UUID
	diffErr           error
}

func (s *historyStore) ListApplicationSBOMs(_ context.Context, _, appID uuid.UUID, track string, limit int) (*store.SBOMList, error) {
	s.gotApp, s.gotTrack = appID, track
	return &store.SBOMList{Items: []store.SBOMSummary{{ID: uuid.New(), Track: "main", ComponentCount: 3, Format: "cyclonedx", Newest: true, CreatedAt: time.Now()}},
		Tracks: []string{"main"}}, nil
}

func (s *historyStore) DiffApplicationSBOMs(_ context.Context, _, appID, from, to uuid.UUID) (*store.SBOMDiff, error) {
	s.gotApp, s.gotFrom, s.gotTo = appID, from, to
	if s.diffErr != nil {
		return nil, s.diffErr
	}
	return &store.SBOMDiff{From: store.SBOMSummary{ID: from}, To: store.SBOMSummary{ID: to},
		Added:          []store.DiffComponent{{PurlBase: "pkg:npm/express", Name: "express", Versions: []string{"4.19.0"}, Licenses: []string{"MIT"}}},
		Removed:        []store.DiffComponent{},
		VersionChanged: []store.ComponentChange{}, LicenseChanged: []store.ComponentChange{}}, nil
}

func (s *historyStore) ComponentHistory(_ context.Context, _, appID uuid.UUID, purlBase, track string) (*store.ComponentHistory, error) {
	s.gotApp, s.gotBase, s.gotTrack = appID, purlBase, track
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	return &store.ComponentHistory{PurlBase: purlBase, Name: "lodash", FirstSeen: &at, LastSeen: &at, Present: true,
		Versions: []store.VersionSeen{{Version: "4.17.21", FirstSeen: at, LastSeen: at, SBOMs: 1, Tracks: []string{"main"}}}, SBOMsHeld: 1, OldestHeld: &at}, nil
}

func TestAPI_SBOMHistory(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	otherTenant := uuid.MustParse("01931f6a-0000-7000-8000-0000000000ff")
	mem := ingest.NewMemoryStore()
	appID := domain.NewID()
	if err := mem.CreateApplication(ctx, &domain.Application{ID: appID, TenantID: tenantID, Slug: "shop", Name: "Shop"}); err != nil {
		t.Fatal(err)
	}
	hs := &historyStore{MemoryStore: mem}
	authn := auth.NewAuthenticatorWithStore(mem)
	admin := authn.DefaultAdminToken(tenantID)
	viewer, vrec, err := auth.GenerateToken(tenantID, auth.RoleViewer, "viewer", []string{"*"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.SaveToken(ctx, vrec); err != nil {
		t.Fatal(err)
	}
	foreign := authn.DefaultAdminToken(otherTenant)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(hs, nil, authn).RegisterRoutes(mux)
	get := func(path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	base := "/api/v1/applications/" + appID.String()

	t.Run("list", func(t *testing.T) {
		rec := get(base+"/sboms?track=main", viewer)
		var out struct {
			Application uuid.UUID           `json:"application"`
			Track       string              `json:"track"`
			Items       []store.SBOMSummary `json:"items"`
			Tracks      []string            `json:"tracks"`
			Truncated   bool                `json:"truncated"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if out.Application != appID || out.Track != "main" || len(out.Items) != 1 || !out.Items[0].Newest || hs.gotTrack != "main" || hs.gotApp != appID {
			t.Errorf("answer %+v, asked track %q", out, hs.gotTrack)
		}
		if rec := get(base+"/sboms", viewer); rec.Code != 200 || hs.gotTrack != "" {
			t.Errorf("no track lists every track: %d %q", rec.Code, hs.gotTrack)
		}
		if rec := get(base+"/sboms?track="+url.QueryEscape("a\nb"), viewer); rec.Code != 400 {
			t.Errorf("a track with a newline: %d", rec.Code)
		}
	})

	t.Run("diff", func(t *testing.T) {
		from, to := uuid.New(), uuid.New()
		rec := get(base+"/sboms/diff?from="+from.String()+"&to="+to.String(), viewer)
		var out store.SBOMDiff
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if hs.gotFrom != from || hs.gotTo != to || hs.gotApp != appID || len(out.Added) != 1 || out.Removed == nil {
			t.Errorf("answer %+v", out)
		}
		for name, q := range map[string]string{"missing": "", "not ids": "?from=a&to=b", "same": "?from=" + from.String() + "&to=" + from.String()} {
			if rec := get(base+"/sboms/diff"+q, viewer); rec.Code != 400 {
				t.Errorf("%s: %d", name, rec.Code)
			}
		}
		// An SBOM of another application or tenant: the store says not found, the API says 404.
		hs.diffErr = store.ErrNotFound
		defer func() { hs.diffErr = nil }()
		if rec := get(base+"/sboms/diff?from="+from.String()+"&to="+to.String(), viewer); rec.Code != 404 {
			t.Errorf("a foreign SBOM: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("history", func(t *testing.T) {
		rec := get(base+"/components/history?purl_base="+url.QueryEscape("pkg:maven/org.apache/commons")+"&track=main", viewer)
		var out store.ComponentHistory
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if hs.gotBase != "pkg:maven/org.apache/commons" || hs.gotTrack != "main" || !out.Present || len(out.Versions) != 1 {
			t.Errorf("asked %q %q, answer %+v", hs.gotBase, hs.gotTrack, out)
		}
		if rec := get(base+"/components/history", viewer); rec.Code != 400 {
			t.Errorf("no purl_base: %d", rec.Code)
		}
	})

	t.Run("access", func(t *testing.T) {
		paths := []string{base + "/sboms", base + "/sboms/diff?from=" + uuid.NewString() + "&to=" + uuid.NewString(), base + "/components/history?purl_base=pkg:npm/a"}
		for _, p := range paths {
			if rec := get(p, ""); rec.Code != 401 {
				t.Errorf("%s without a token: %d", p, rec.Code)
			}
			// Another tenant cannot see the application at all.
			if rec := get(p, foreign); rec.Code != 404 {
				t.Errorf("%s from another tenant: %d", p, rec.Code)
			}
			if rec := get(p, admin); rec.Code != 200 {
				t.Errorf("%s as admin: %d %s", p, rec.Code, rec.Body.String())
			}
		}
		if rec := get("/api/v1/applications/"+uuid.NewString()+"/sboms", admin); rec.Code != 404 {
			t.Errorf("an unknown application: %d", rec.Code)
		}
		if rec := get("/api/v1/applications/not-an-id/sboms", admin); rec.Code != 404 {
			t.Errorf("a malformed id: %d", rec.Code)
		}
	})

	t.Run("memory store", func(t *testing.T) {
		mux := http.NewServeMux()
		query.NewAPIWithAuth(mem, nil, authn).RegisterRoutes(mux)
		req := httptest.NewRequest("GET", base+"/sboms", nil)
		req.Header.Set("Authorization", "Bearer "+admin)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("without PostgreSQL the history says so: %d", rec.Code)
		}
	})
}
