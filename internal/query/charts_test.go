package query_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// A store that keeps no history answers 501, never charts with nothing in them that read as "nothing is open".
func TestChartsNeedAStoreThatHasTheHistory(t *testing.T) {
	mem := ingest.NewMemoryStore()
	authn := auth.NewAuthenticatorWithStore(mem)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(mem, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	token := authn.DefaultAdminToken(uuid.MustParse("01931f6a-0000-7000-8000-000000000000"))
	for _, path := range []string{"/api/v1/dashboards/charts", "/api/v1/applications/" + uuid.NewString() + "/trend"} {
		for bearer, want := range map[string]int{token: http.StatusNotImplemented, "nope": http.StatusUnauthorized} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+bearer)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("%s: %d, want %d: %s", path, rec.Code, want, rec.Body.String())
			}
		}
	}
}
