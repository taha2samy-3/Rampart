package query_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// slowStore is a database that does not answer in time.
type slowStore struct {
	*ingest.MemoryStore
	app, sbom, analyses error
}

func (s *slowStore) GetApplication(ctx context.Context, tenant, id uuid.UUID) (*domain.Application, error) {
	if s.app != nil {
		return nil, s.app
	}
	return s.MemoryStore.GetApplication(ctx, tenant, id)
}

func (s *slowStore) GetSBOM(ctx context.Context, tenant, asset uuid.UUID) (*domain.SBOM, []domain.SBOMComponent, error) {
	if s.sbom != nil {
		return nil, nil, s.sbom
	}
	return s.MemoryStore.GetSBOM(ctx, tenant, asset)
}

func (s *slowStore) ListAnalyzers(ctx context.Context, tenant uuid.UUID) ([]domain.StoredAnalyzerObject, error) {
	if s.analyses != nil {
		return nil, s.analyses
	}
	return s.MemoryStore.ListAnalyzers(ctx, tenant)
}

// A database that did not answer used to be told as "Application not found": the page then said that the application does
// not exist, and did not try again. It is 503, which the page tries again (D257).
func TestADatabaseThatDoesNotAnswerIsNotNotFound(t *testing.T) {
	ctx := context.Background()
	tenant := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	app, asset := uuid.New(), uuid.New()
	st := &slowStore{MemoryStore: ingest.NewMemoryStore()}
	_ = st.CreateApplication(ctx, &domain.Application{ID: app, TenantID: tenant, Name: "checkout", Slug: "checkout"})
	_ = st.CreateAsset(ctx, &domain.Asset{ID: asset, TenantID: tenant, ApplicationID: &app, Type: domain.AssetRepository, Key: "checkout"})
	_ = st.SaveSBOM(ctx, &domain.SBOM{ID: uuid.New(), TenantID: tenant, AssetID: asset, Format: "cyclonedx", CreatedAt: time.Now()}, nil)
	authn := auth.NewAuthenticatorWithStore(st)
	token := authn.DefaultAdminToken(tenant)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/v1/applications/"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	late := fmt.Errorf("begin: %w", context.DeadlineExceeded)
	pages := []string{"/freshness", "/releases", "/provenance", "/sources", "/codeowners", "/catalog-info", "/components"}
	for _, p := range pages {
		st.app = late
		if w := get(app.String() + p); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s with a database that does not answer: %d %s", p, w.Code, w.Body)
		}
		st.app = store.ErrNotFound
		if w := get(app.String() + p); w.Code != http.StatusNotFound {
			t.Errorf("%s of an application that is not there: %d", p, w.Code)
		}
		st.app = nil
		if w := get("not-an-id" + p); w.Code != http.StatusNotFound && w.Code != http.StatusBadRequest {
			t.Errorf("%s with an id that is not one: %d", p, w.Code)
		}
	}
	// Half an answer would say that there is no SBOM, or that nothing compares it.
	st.sbom = late
	if w := get(app.String() + "/freshness"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("the SBOM could not be read: %d %s", w.Code, w.Body)
	}
	st.sbom, st.analyses = nil, late
	if w := get(app.String() + "/freshness"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("the analyzers could not be read: %d %s", w.Code, w.Body)
	}
	st.analyses = nil
	if w := get(app.String() + "/freshness"); w.Code != http.StatusOK {
		t.Errorf("with everything there: %d %s", w.Code, w.Body)
	}
}

// The matcher compares with what the OSV feed loaded. One that ran before found nothing because there was nothing to find
// it in, and the page must not take that for a clean bill (D257).
func TestFreshness_AnAnalysisBeforeTheDataIsNotAnAnswer(t *testing.T) {
	ctx := context.Background()
	tenant := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	ran := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	before, after := ran.Add(-time.Hour), ran.Add(time.Hour)
	for name, tc := range map[string]struct {
		kind     string
		findings int
		feeds    []domain.FeedState
		custom   string
		want     string
	}{
		"the feed never loaded":        {"sbom", 0, nil, "", "no_data"},
		"it is loading now":            {"sbom", 0, []domain.FeedState{{Feed: "osv", Status: "syncing"}}, "", "no_data"},
		"it loaded after the analysis": {"sbom", 0, []domain.FeedState{{Feed: "osv", Status: "success", LastSync: &after}}, "", "no_data"},
		"it was loaded":                {"sbom", 0, []domain.FeedState{{Feed: "osv", Status: "success", LastSync: &before}}, "", "completed"},
		"it found something":           {"sbom", 3, nil, "", "completed"},
		"a service has its own data":   {"external", 0, nil, "", "completed"},
		"a custom feed of advisories":  {"sbom", 0, []domain.FeedState{{Feed: "acme", Status: "success", LastSync: &before}}, domain.CustomFeedOSVZip, "completed"},
		"a custom feed of another kind": {"sbom", 0, []domain.FeedState{{Feed: "acme", Status: "success", LastSync: &before}}, "intel-jsonl",
			"no_data"},
	} {
		t.Run(name, func(t *testing.T) {
			st := ingest.NewMemoryStore()
			app, asset, sbom := uuid.New(), uuid.New(), uuid.New()
			_ = st.CreateApplication(ctx, &domain.Application{ID: app, TenantID: tenant, Name: "checkout", Slug: "checkout"})
			_ = st.CreateAsset(ctx, &domain.Asset{ID: asset, TenantID: tenant, ApplicationID: &app, Type: domain.AssetRepository, Key: "checkout"})
			_ = st.SaveSBOM(ctx, &domain.SBOM{ID: sbom, TenantID: tenant, AssetID: asset, Format: "cyclonedx", CreatedAt: ran}, nil)
			_ = st.SaveSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenant, SBOMID: sbom, Analyzer: domain.AnalyzerRef{Kind: tc.kind, Scope: "cluster", Name: "m"},
				State: domain.AnalysisCompleted, Findings: tc.findings, FinishedAt: &ran, CreatedAt: ran, UpdatedAt: ran})
			if tc.custom != "" {
				st.SetClusterFeedMirror(&domain.FeedMirrorSpec{Custom: []domain.CustomFeed{{Name: "acme", URL: "https://feeds.example/a", Format: tc.custom}}})
			}
			for _, f := range tc.feeds {
				st.SetFeedState(f)
			}
			authn := auth.NewAuthenticatorWithStore(st)
			mux := http.NewServeMux()
			query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
			r := httptest.NewRequest("GET", "/api/v1/applications/"+app.String()+"/freshness", nil)
			r.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenant))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			var got query.ApplicationFreshnessResponse
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Analyzers) != 1 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if s := got.Analyzers[0].State; s != tc.want {
				t.Errorf("state %q, want %q", s, tc.want)
			}
		})
	}
}

type scheduledSync struct{ fakeSync }

func (scheduledSync) Schedule() (every, retry time.Duration) { return 6 * time.Hour, 30 * time.Minute }

// The Feeds page shows the queue of a round and when each feed is due again; what is left of an earlier sync is not told
// as the state of this one.
func TestFeedsSayTheirPlaceAndTheirTimes(t *testing.T) {
	st := ingest.NewMemoryStore()
	on := true
	st.SetClusterFeedMirror(&domain.FeedMirrorSpec{NVD: &domain.NVDSource{Enabled: &on}})
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	two, took, why := 2, int64(2400000), "upstream down"
	st.SetFeedState(domain.FeedState{Feed: "cisa_kev", Status: "syncing", StartedAt: &at, Error: &why, Progress: &domain.FeedProgress{Part: "Go", Number: 2, Parts: 8}})
	st.SetFeedState(domain.FeedState{Feed: "nvd", Status: "queued", QueuePosition: &two, LastSync: &at, DurationMs: &took, Error: &why, StartedAt: &at})
	st.SetFeedState(domain.FeedState{Feed: "first_epss", Status: "success", LastSync: &at, FinishedAt: &at, Progress: &domain.FeedProgress{Part: "old"}})
	st.SetFeedState(domain.FeedState{Feed: "osv", Status: "error", Error: &why, FinishedAt: &at, LastSync: &at})
	authn := auth.NewAuthenticatorWithStore(st)
	get := func(sync query.FeedSyncer) (query.FeedsListResponse, map[string]query.FeedItemResponse) {
		api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
		api.SetFeedSyncer(sync)
		mux := http.NewServeMux()
		api.RegisterRoutes(mux)
		r := httptest.NewRequest("GET", "/api/v1/feeds", nil)
		r.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(uuid.MustParse("01931f6a-0000-7000-8000-000000000000")))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var res query.FeedsListResponse
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		by := map[string]query.FeedItemResponse{}
		for _, it := range res.Items {
			by[it.Name] = it
		}
		return res, by
	}
	res, by := get(scheduledSync{})
	if res.IntervalSeconds != 21600 || res.RetrySeconds != 1800 {
		t.Errorf("times: %d, %d", res.IntervalSeconds, res.RetrySeconds)
	}
	if k := by["cisa_kev"]; k.StartedAt == nil || k.Progress == nil || k.Progress.Number != 2 || k.Error != nil || k.QueuePosition != nil || k.NextSync != nil {
		t.Errorf("running: %+v", k)
	}
	if n := by["nvd"]; n.QueuePosition == nil || *n.QueuePosition != 2 || n.Error != nil || n.StartedAt != nil || n.DurationMs == nil || n.LastSync == nil {
		t.Errorf("waiting: %+v", n)
	}
	if e := by["first_epss"]; e.NextSync == nil || !e.NextSync.Equal(at.Add(6*time.Hour)) || e.LastAttempt == nil || e.Progress != nil {
		t.Errorf("synced: %+v", e)
	}
	if o := by["osv"]; o.Error == nil || *o.Error != why || o.NextSync != nil {
		t.Errorf("failed: %+v", o)
	}
	if res, by = get(nil); res.IntervalSeconds != 0 || by["first_epss"].NextSync != nil {
		t.Errorf("a server that does not sync names no time: %+v", by["first_epss"])
	}
}
