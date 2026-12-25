package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

type advisoryStore struct {
	*inventoryStore
	loaded []string
	others map[uuid.UUID][]string
	err    error
}

func (s *advisoryStore) LoadedEcosystems(context.Context) ([]string, error) {
	return append([]string(nil), s.loaded...), s.err
}
func (s *advisoryStore) AssetsComparedByOthers(context.Context, uuid.UUID, uuid.UUID) (map[uuid.UUID][]string, error) {
	return s.others, nil
}

// D259: "none open" is an answer only for a package that something could compare.
func TestApplicationPackages_SayWhatWasNotCompared(t *testing.T) {
	tenantID, appID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000"), uuid.New()
	image, repo := uuid.New(), uuid.New()
	deb := store.InventoryComponent{Name: "bash", Version: "5.2", Purl: "pkg:deb/debian/bash@5.2?distro=debian-12", AssetID: image}
	npm := store.InventoryComponent{Name: "axios", Version: "1.0.0", Purl: "pkg:npm/axios@1.0.0", AssetID: repo}
	guard := store.InventoryComponent{Name: "curl", Version: "8", Purl: "pkg:apk/chainguard/curl@8", AssetID: image}
	open := deb
	open.Vulnerabilities = 2
	cursor := func(names ...string) *string {
		eco := map[string]any{}
		for _, n := range names {
			eco[n] = map[string]int{"records": 1}
		}
		b, _ := json.Marshal(map[string]any{"v": 1, "ecosystems": eco})
		s := string(b)
		return &s
	}
	noData := func(e string) string { return matcher.GapNoData + " " + e }

	for name, c := range map[string]struct {
		comp   store.InventoryComponent
		loaded []string
		cursor *string
		custom string
		others []string
		want   string
	}{
		"its ecosystem is loaded":                       {npm, []string{"npm"}, cursor("npm"), "", nil, ""},
		"its ecosystem is not":                          {deb, []string{"npm"}, cursor("npm"), "", nil, noData("Debian")},
		"a vulnerability is open, so something did":     {open, []string{"npm"}, cursor("npm"), "", nil, ""},
		"an external analyzer completed":                {deb, []string{"npm"}, cursor("npm"), "", []string{store.ComparedByExternal}, ""},
		"a scanner of packages read it":                 {deb, []string{"npm"}, cursor("npm"), "", []string{"cluster:trivy"}, ""},
		"a scanner of code says nothing about packages": {deb, []string{"npm"}, cursor("npm"), "", []string{"semgrep"}, noData("Debian")},
		"an SBOM is a list and no comparison":           {deb, []string{"npm"}, cursor("npm"), "", []string{"cyclonedx", "spdx"}, noData("Debian")},
		"a few came along with Wolfi":                   {guard, []string{"Chainguard", "Wolfi"}, cursor("Wolfi"), "", nil, noData("Chainguard")},
		"it has an archive of its own":                  {guard, []string{"Chainguard", "Wolfi"}, cursor("Wolfi", "Chainguard"), "", nil, ""},
		"the organisation's own feed may have brought":  {guard, []string{"Chainguard"}, cursor("Wolfi"), domain.CustomFeedOSVZip, nil, ""},
		"its own feed is not of advisories":             {guard, []string{"Chainguard"}, cursor("Wolfi"), "intel-jsonl", nil, noData("Chainguard")},
		"loaded before the feed kept a list":            {deb, []string{"Debian:12"}, nil, "", nil, ""},
		"nothing is loaded":                             {npm, nil, nil, "", nil, noData("npm")},
	} {
		mem := ingest.NewMemoryStore()
		if err := mem.CreateApplication(context.Background(), &domain.Application{ID: appID, TenantID: tenantID, Name: "shop", Slug: "shop"}); err != nil {
			t.Fatal(err)
		}
		mem.SetFeedState(domain.FeedState{Feed: "osv", Status: "success", Cursor: c.cursor})
		if c.custom != "" {
			mem.SetClusterFeedMirror(&domain.FeedMirrorSpec{Custom: []domain.CustomFeed{{Name: "ours", Format: c.custom}}})
		}
		st := &advisoryStore{inventoryStore: &inventoryStore{MemoryStore: mem, comps: []store.InventoryComponent{c.comp}}, loaded: c.loaded, others: map[uuid.UUID][]string{c.comp.AssetID: c.others}}
		get := func() *httptest.ResponseRecorder {
			authn := auth.NewAuthenticatorWithStore(mem)
			mux := http.NewServeMux()
			query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
			req := httptest.NewRequest("GET", "/api/v1/applications/"+appID.String()+"/components", nil)
			req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenantID))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		var body struct {
			Components []struct {
				NotCompared *matcher.Gap `json:"not_compared"`
			} `json:"components"`
		}
		if rec := get(); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil || len(body.Components) != 1 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		got := ""
		if g := body.Components[0].NotCompared; g != nil {
			got = fmt.Sprintf("%s %s", g.Reason, g.Ecosystem)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		st.err = errors.New("no such table")
		if rec := get(); rec.Code != 500 {
			t.Errorf("%s: a question that was not answered is not \"none\": %d", name, rec.Code)
		}
	}
}

type ecosystemSync struct {
	fakeSync
	names []string
}

func (s ecosystemSync) Ecosystems(context.Context) []string { return s.names }

// D259: the feed page names the ecosystems that OSV is read for, and which of them are there.
func TestFeeds_NameTheEcosystemsOfOSV(t *testing.T) {
	off := false
	cursor := `{"v":1,"ecosystems":{"npm":{"records":7},"Go":{"records":3}}}`
	for name, c := range map[string]struct {
		mirror *domain.FeedMirrorSpec
		sync   query.FeedSyncer
		want   string
	}{
		"what a round reads":          {nil, ecosystemSync{names: []string{"npm", "Debian"}}, "[{npm true 7} {Debian false 0}]"},
		"a server that does not sync": {&domain.FeedMirrorSpec{OSV: &domain.OSVSource{Ecosystems: []string{"Go"}}}, nil, "[{Go true 3}]"},
		"switched off":                {&domain.FeedMirrorSpec{OSV: &domain.OSVSource{Enabled: &off, Ecosystems: []string{"Go"}}}, ecosystemSync{names: []string{"npm"}}, "[]"},
		"nothing says which":          {nil, nil, "[]"},
	} {
		st := ingest.NewMemoryStore()
		st.SetClusterFeedMirror(c.mirror)
		st.SetFeedState(domain.FeedState{Feed: "osv", Status: "success", Cursor: &cursor})
		authn := auth.NewAuthenticatorWithStore(st)
		api := query.NewAPIWithAuth(st, nil, authn)
		if c.sync != nil {
			api.SetFeedSyncer(c.sync)
		}
		mux := http.NewServeMux()
		api.RegisterRoutes(mux)
		req := httptest.NewRequest("GET", "/api/v1/feeds", nil)
		req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(uuid.New()))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var resp query.FeedsListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		for _, it := range resp.Items {
			if got := fmt.Sprint(it.Ecosystems); it.Name == "osv" && got != c.want || it.Name != "osv" && it.Ecosystems != nil {
				t.Errorf("%s: %s has %s, want %s", name, it.Name, got, c.want)
			}
		}
	}
}
