package query_test

import (
	"context"
	"encoding/json"
	"errors"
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

type runningStore struct {
	*ingest.MemoryStore
	tenant, finding uuid.UUID
	images          int
	configured      bool
	fail            string
	limit           int
}

func (s *runningStore) ReadsRunningImages(context.Context) (bool, error) {
	if s.fail == "configured" {
		return false, errors.New("down")
	}
	return s.configured, nil
}

func (s *runningStore) RunningImagesOfApplication(_ context.Context, _, _ uuid.UUID, limit int) ([]domain.RunningImageView, error) {
	if s.fail == "images" {
		return nil, errors.New("down")
	}
	s.limit = limit
	out := []domain.RunningImageView{}
	for i := 0; i < s.images && i < limit; i++ {
		out = append(out, domain.RunningImageView{RunningImage: domain.RunningImage{TenantID: s.tenant, Workload: domain.Workload{Cluster: "prod", Namespace: "pay", Kind: "Deployment", Name: "shop"}, Reference: "acme/shop:1", Application: "of-the-label", Pods: 2},
			Build: &domain.ImageBuild{Verified: true, Level: 3, Commit: "c0ffee"}})
	}
	return out, nil
}

func (s *runningStore) RunningImagesOfFinding(ctx context.Context, tenantID, findingID uuid.UUID, limit int) ([]domain.RunningImageView, error) {
	if tenantID != s.tenant || findingID != s.finding {
		return nil, store.ErrNotFound
	}
	return s.RunningImagesOfApplication(ctx, tenantID, findingID, limit)
}

// D238: what runs is read by a member of the tenant, an empty answer says whether anything looks, and a long one says that it was cut.
func TestRunningAPI(t *testing.T) {
	st := &runningStore{MemoryStore: ingest.NewMemoryStore(), tenant: domain.NewID(), finding: domain.NewID(), images: 1, configured: true}
	app := &domain.Application{ID: domain.NewID(), TenantID: st.tenant, Slug: "shop", Name: "Shop"}
	if err := st.CreateApplication(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	token := func(tenant uuid.UUID, secret string) string {
		tok := auth.FormatToken(tenant, secret)
		authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
		return tok
	}
	mine, other := token(st.tenant, "viewer_tok_running"), token(domain.NewID(), "viewer_tok_another")
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	get := func(tok, path string) (int, query.RunningImagesResponse, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var res query.RunningImagesResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res, rec.Body.String()
	}
	ofApp, ofFinding := "/api/v1/applications/"+app.ID.String()+"/running", "/api/v1/findings/"+st.finding.String()+"/running"
	for _, path := range []string{ofApp, ofFinding} {
		if code, _, _ := get("", path); code != http.StatusUnauthorized {
			t.Errorf("%s signed out: %d", path, code)
		}
		if code, _, _ := get(other, path); code != http.StatusNotFound {
			t.Errorf("%s of another tenant: %d", path, code)
		}
		st.images, st.configured = 1, true
		code, res, body := get(mine, path)
		if code != http.StatusOK || len(res.Items) != 1 || !res.Configured || res.More || res.Items[0].Build == nil || res.Items[0].Build.Level != 3 || res.Items[0].Pods != 2 {
			t.Errorf("%s: %d %s", path, code, body)
		}
		st.images, st.configured = 0, false
		if _, res, body = get(mine, path); res.Items == nil || len(res.Items) != 0 || res.Configured {
			t.Errorf("%s with nothing that looks: %s", path, body)
		}
		st.images = 500
		if _, res, _ = get(mine, path); len(res.Items) != 500 || res.More {
			t.Errorf("%s of exactly the limit: %d, more %v", path, len(res.Items), res.More)
		}
		st.images = 501
		if _, res, _ = get(mine, path); len(res.Items) != 500 || !res.More || st.limit != 501 {
			t.Errorf("%s over the limit: %d, more %v, asked for %d", path, len(res.Items), res.More, st.limit)
		}
		for _, st.fail = range []string{"images", "configured"} {
			if code, _, _ := get(mine, path); code != http.StatusInternalServerError {
				t.Errorf("%s when %s cannot be read: %d", path, st.fail, code)
			}
		}
		st.fail = ""
	}
	for _, path := range []string{"/api/v1/applications/not-an-id/running", "/api/v1/findings/not-an-id/running", "/api/v1/applications/" + domain.NewID().String() + "/running", "/api/v1/findings/" + domain.NewID().String() + "/running"} {
		if code, _, _ := get(mine, path); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
}

// A store that keeps nothing of the cluster answers that nothing is configured.
func TestRunningAPIWithoutTheStore(t *testing.T) {
	st, tenant := ingest.NewMemoryStore(), domain.NewID()
	authn := auth.NewAuthenticatorWithStore(st)
	tok := auth.FormatToken(tenant, "viewer_tok_none")
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/findings/"+domain.NewID().String()+"/running", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "{\"items\":[],\"configured\":false}\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
}
