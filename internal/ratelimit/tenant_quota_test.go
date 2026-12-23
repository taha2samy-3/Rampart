package ratelimit_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config"
	"rampart/internal/domain"
	"rampart/internal/ratelimit"
)

// D233: the uploads of an hour are held to the smallest of the platform's limit, the tenant's and the token's.
func TestTenantQuota_TheSmallestLimitWins(t *testing.T) {
	ptr := func(n int64) *int64 { return &n }
	for name, c := range map[string]struct {
		platform      int
		tenant, token *int64
		err           error
		accepted      int
		who           string
	}{
		"the tenant's is lower":          {platform: 10, tenant: ptr(2), accepted: 2, who: "tenant"},
		"the tenant's is higher":         {platform: 3, tenant: ptr(50), accepted: 3, who: "tenant"},
		"the token's is lower":           {platform: 10, tenant: ptr(4), token: ptr(1), accepted: 1, who: "token"},
		"the token's is over tenant's":   {platform: 10, tenant: ptr(2), token: ptr(5), accepted: 2, who: "tenant"},
		"the quotas cannot be read":      {platform: 3, tenant: ptr(1), err: errors.New("down"), accepted: 3, who: "tenant"},
		"the tenant has none of its own": {platform: 2, accepted: 2, who: "tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			store := &mockQuotaStore{usage: map[string]int64{}, quotas: domain.TenantQuotas{MaxIngestsPerHour: c.tenant}, quotasErr: c.err}
			authn := auth.NewAuthenticator()
			tenant := domain.NewID()
			raw := auth.FormatToken(tenant, "tenant_quota_secret_123456789")
			authn.RegisterToken(raw, &auth.TokenRecord{ID: uuid.New(), TenantID: tenant, Subject: "ci", Role: auth.RoleIngest, Quota: c.token, CreatedAt: time.Now().UTC()})
			h := ratelimit.NewMiddleware(config.LimitsConfig{APIPerSecond: 1000, IngestPerHour: c.platform, ReportBytes: 1 << 20}, store, authn).
				Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
			send := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/ingest/v1/reports", strings.NewReader("r"))
				req.Header.Set("Authorization", "Bearer "+raw)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w
			}
			for i := range c.accepted {
				if w := send(); w.Code != http.StatusAccepted {
					t.Fatalf("upload %d: %d %s", i+1, w.Code, w.Body)
				}
			}
			w := send()
			if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "for this "+c.who) || w.Header().Get("Retry-After") == "" {
				t.Errorf("upload %d: %d %s", c.accepted+1, w.Code, w.Body)
			}
		})
	}
}
