package ratelimit_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"rampart/internal/auth"
	"rampart/internal/config"
	"rampart/internal/domain"
	"rampart/internal/ratelimit"
)

// A company whose people all come from one address is not stopped by the limit of that address; an address that sends unknown credentials is.
func TestRateLimit_ManyPeopleBehindOneAddress(t *testing.T) {
	for _, path := range []string{"/api/v1/findings", "/ingest/v1/runs"} {
		t.Run(path, func(t *testing.T) {
			authn := auth.NewAuthenticator()
			var tokens []string
			for i := range 30 {
				tenant := domain.NewID()
				raw := auth.FormatToken(tenant, fmt.Sprintf("many_people_secret_%08d", i))
				authn.RegisterToken(raw, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: fmt.Sprintf("p%d", i), Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
				tokens = append(tokens, raw)
			}
			h := ratelimit.NewMiddleware(config.LimitsConfig{APIPerSecond: 5}, &mockQuotaStore{usage: map[string]int64{}}, authn).
				Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
			get := func(token string) int {
				r := httptest.NewRequest(http.MethodGet, path, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w.Code
			}
			for round := range 5 { // 150 requests, and the address has 40
				for i, token := range tokens {
					if code := get(token); code != http.StatusOK {
						t.Fatalf("round %d, person %d: %d", round, i, code)
					}
				}
			}
			refused := 0
			for range 200 {
				if get("unknown") == http.StatusTooManyRequests {
					refused++
				}
			}
			if refused < 100 {
				t.Errorf("unknown credentials were refused %d times of 200", refused)
			}
		})
	}
}
