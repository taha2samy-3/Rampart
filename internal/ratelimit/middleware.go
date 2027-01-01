package ratelimit

import (
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/clientip"
	"rampart/internal/config"
	"rampart/internal/domain"
)

var lastQuotaErrLog atomic.Int64

// Middleware enforces rate limits on /api/v1 and /ingest/v1 and quotas across replicas.
type Middleware struct {
	limiter        *Limiter
	store          QuotaStore
	authn          *auth.Authenticator
	apiRate        float64
	apiBurst       int
	quotaHourly    int64
	maxReportBytes int64
}

// NewMiddleware creates a new rate limit and quota middleware.
func NewMiddleware(cfg config.LimitsConfig, store QuotaStore, authn *auth.Authenticator) *Middleware {
	apiRate := float64(cfg.APIPerSecond)
	if apiRate <= 0 {
		apiRate = domain.DefaultRequestsPerSecond
	}
	quotaHourly := int64(cfg.IngestPerHour)
	if quotaHourly <= 0 {
		quotaHourly = domain.DefaultUploadsPerHour
	}
	maxReportBytes := cfg.ReportBytes
	if maxReportBytes <= 0 {
		maxReportBytes = 52428800 // 50 MiB
	}

	return &Middleware{
		limiter:        NewLimiter(apiRate, int(apiRate)),
		store:          store,
		authn:          authn,
		apiRate:        apiRate,
		apiBurst:       int(math.Max(10, apiRate)),
		quotaHourly:    quotaHourly,
		maxReportBytes: maxReportBytes,
	}
}

// tighten returns the rate and burst for a caller whose token may carry its own rate. A token can only lower the
// platform rate, never raise it (D79, the "tighten, never loosen" rule of D22): whoever can create a token must not
// be able to lift their tenant above the platform's limit.
func (m *Middleware) tighten(tokenRate *int) (float64, int) {
	if tokenRate == nil || *tokenRate <= 0 || float64(*tokenRate) >= m.apiRate {
		return m.apiRate, m.apiBurst
	}
	rate := float64(*tokenRate)
	return rate, int(math.Min(float64(m.apiBurst), math.Max(5, rate)))
}

// Wrap returns an http.Handler that enforces rate limits and quotas.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Inbound webhooks live under /hooks (D78) with their own limiter; this middleware never sees them.
		if strings.HasPrefix(path, "/api/v1") {
			var ok bool
			r, ok = m.handleAPIRateLimit(w, r)
			if !ok {
				return
			}
		} else if strings.HasPrefix(path, "/scim/v2/") { // an identity provider, whose token is not one of the API's (D235)
			if !m.allow(w, "scim:ip:"+clientip.Of(r), m.apiRate, m.apiBurst) {
				return
			}
		} else if strings.HasPrefix(path, "/oauth/") { // assistants that ask to be connected (D242)
			if !m.allow(w, "oauth:ip:"+clientip.Of(r), m.apiRate, m.apiBurst) {
				return
			}
		} else if path == "/auth/device" || strings.HasPrefix(path, "/auth/device/") { // RFC 8628 device endpoints (per-endpoint bucket)
			bucket := "other"
			switch path {
			case "/auth/device":
				bucket = "page"
			case "/auth/device/code":
				bucket = "code"
			case "/auth/device/verify":
				bucket = "verify"
			case "/auth/device/token":
				bucket = "token"
			}
			deviceRate := math.Min(m.apiRate, 5)
			deviceBurst := int(math.Min(float64(m.apiBurst), 10))
			if bucket == "code" {
				// Asking for a code is the only one of these that takes memory. At one a second an address needs longer to fill the
				// table of auth.DeviceAuthManager than a code lives, so it cannot push out somebody else's (D271).
				deviceRate = math.Min(deviceRate, 1)
			}
			if !m.allow(w, "device:"+bucket+":ip:"+clientip.Of(r), deviceRate, deviceBurst) {
				return
			}
		} else if strings.HasPrefix(path, "/ingest/v1") {
			var ok bool
			r, ok = m.handleIngestRateLimitAndQuota(w, r)
			if !ok {
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func preAuthKey(r *http.Request, scope string) string {
	return "preauth:" + scope + ":ip:" + clientip.Of(r)
}

// authenticate finds who sent the request. A request of somebody known does not count against the address: a whole company can come from
// one address, and every person and token has a limit of its own (D294).
func (m *Middleware) authenticate(r *http.Request, scope string) (*http.Request, *auth.ContextUser) {
	if m.authn == nil {
		return r, nil
	}
	user, _ := m.authn.AuthenticateRequest(r)
	if user == nil {
		return r, nil
	}
	m.limiter.Refund(preAuthKey(r, scope))
	return auth.WithVerifiedUser(r, user), user
}

// allowPreAuth stops an address that keeps sending requests nobody is known for, before their credentials are looked up again.
func (m *Middleware) allowPreAuth(w http.ResponseWriter, r *http.Request, scope string) bool {
	preRate := math.Max(m.apiRate*2, 20)
	preBurst := int(math.Max(float64(m.apiBurst)*2, 40))
	allowed, retryAfter, limit, remaining := m.limiter.Allow(preAuthKey(r, scope), preRate, preBurst)
	if !allowed {
		WriteRateLimitHeaders(w, limit, remaining, retryAfter)
		Problem429(
			w,
			"rate-limit-exceeded",
			"Too Many Requests",
			"Rate limit exceeded. Please retry after "+retryAfter.String()+".",
			retryAfter,
		)
		return false
	}
	return true
}

func (m *Middleware) handleAPIRateLimit(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if !m.allowPreAuth(w, r, "api") {
		return r, false
	}
	r, user := m.authenticate(r, "api")
	return r, m.AllowUser(w, r, user)
}

// AllowUser counts one request of a person or a token, or of an address when user is nil, and answers 429 when it is one too many. The MCP
// endpoint calls it: what an assistant asks counts as asked by its person (D242).
func (m *Middleware) AllowUser(w http.ResponseWriter, r *http.Request, user *auth.ContextUser) bool {
	key := "api:ip:" + clientip.Of(r)
	rate := m.apiRate
	burst := m.apiBurst

	if user != nil && user.Subject != "" {
		key = "api:tok:" + user.TenantID.String() + ":" + user.Subject
		rate, burst = m.tighten(user.RateLimit)
	}

	return m.allow(w, key, rate, burst)
}

// allow counts one request of key and answers 429 when it is one too many.
func (m *Middleware) allow(w http.ResponseWriter, key string, rate float64, burst int) bool {
	allowed, retryAfter, limit, remaining := m.limiter.Allow(key, rate, burst)
	WriteRateLimitHeaders(w, limit, remaining, retryAfter)

	if !allowed {
		Problem429(
			w,
			"rate-limit-exceeded",
			"Too Many Requests",
			"API rate limit exceeded. Please retry after "+retryAfter.String()+".",
			retryAfter,
		)
		return false
	}
	return true
}

func (m *Middleware) handleIngestRateLimitAndQuota(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if !m.allowPreAuth(w, r, "ingest") {
		return r, false
	}
	r, user := m.authenticate(r, "ingest")

	// 1. In-memory token bucket rate limit on /ingest/v1.
	// Keep the tenant bucket at platform rate/burst so tokens with distinct limits cannot
	// replenish or clamp each other's capacity; enforce a separate stable token bucket when
	// a token lowers its own rate.
	var allowed bool
	var retryAfter time.Duration
	var limit, remaining int
	if user != nil && user.TenantID != uuid.Nil {
		tokRate, tokBurst := m.tighten(user.RateLimit)
		if tokRate < m.apiRate || tokBurst < m.apiBurst {
			tokID := user.Subject
			if user.TokenID != uuid.Nil {
				tokID = user.TokenID.String()
			}
			allowed, retryAfter, limit, remaining = m.limiter.Allow("ingest:tok:"+user.TenantID.String()+":"+tokID, tokRate, tokBurst)
			if !allowed {
				WriteRateLimitHeaders(w, limit, remaining, retryAfter)
				Problem429(
					w,
					"rate-limit-exceeded",
					"Too Many Requests",
					"Ingest rate limit exceeded. Please retry after "+retryAfter.String()+".",
					retryAfter,
				)
				return r, false
			}
		}
		tAllowed, tRetry, tLimit, tRem := m.limiter.Allow("ingest:tenant:"+user.TenantID.String(), m.apiRate, m.apiBurst)
		if !tAllowed {
			allowed, retryAfter, limit, remaining = tAllowed, tRetry, tLimit, tRem
		} else if tokRate < m.apiRate || tokBurst < m.apiBurst {
			allowed = true
			if tRem < remaining {
				limit, remaining = tLimit, tRem
			}
		} else {
			allowed, retryAfter, limit, remaining = tAllowed, tRetry, tLimit, tRem
		}
	} else {
		allowed, retryAfter, limit, remaining = m.limiter.Allow("ingest:ip:"+clientip.Of(r), m.apiRate, m.apiBurst)
	}
	WriteRateLimitHeaders(w, limit, remaining, retryAfter)

	if !allowed {
		Problem429(
			w,
			"rate-limit-exceeded",
			"Too Many Requests",
			"Ingest rate limit exceeded. Please retry after "+retryAfter.String()+".",
			retryAfter,
		)
		return r, false
	}

	// 2. Report upload quota enforcement across replicas on ingest mutations
	if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/reports") || strings.HasSuffix(r.URL.Path, "/uploads") || strings.HasSuffix(r.URL.Path, "/sbom")) {
		// Content-Length check against ReportBytes limit
		if r.ContentLength > m.maxReportBytes {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"type":"https://rampart.aspm.dev/problems/payload-too-large","title":"Report payload exceeds maximum allowed size","status":413}`))
			return r, false
		}

		if m.store != nil && user != nil && user.TenantID != uuid.Nil {
			// A token's own quota is counted on its own counter and may only be lower than the tenant's (D79);
			// the tenant's counter always applies, with the platform's limit or the tenant's own lower one (D233), so no token
			// can raise it. When the tenant's quotas cannot be read, the platform's limit applies.
			hourly := m.quotaHourly
			if q, err := m.store.TenantQuotas(r.Context(), user.TenantID); err == nil {
				hourly, _ = q.UploadsPerHour(m.quotaHourly)
			} else {
				slog.WarnContext(r.Context(), "the quotas of the tenant cannot be read; the platform's limit applies", "tenant", user.TenantID, "err", err)
			}
			counters := []struct {
				key   string
				limit int64
				who   string
			}{}
			if user.Quota != nil && *user.Quota > 0 && *user.Quota < hourly && user.Subject != "" {
				counters = append(counters, struct {
					key   string
					limit int64
					who   string
				}{domain.UploadsQuotaKey + ":token:" + user.Subject, *user.Quota, "token"})
			}
			counters = append(counters, struct {
				key   string
				limit int64
				who   string
			}{domain.UploadsQuotaKey, hourly, "tenant"})

			for _, c := range counters {
				allowedQuota, quotaRetryAfter, _, err := CheckAndIncrementQuota(r.Context(), m.store, user.TenantID, c.key, domain.UploadsQuotaWindow, c.limit, 1, time.Now())
				if err != nil {
					// Quota storage failure does not block ingest (D73); log with rate control and continue
					// checking the remaining counter (e.g. tenant counter if token increment failed).
					nowNano := time.Now().UnixNano()
					prev := lastQuotaErrLog.Load()
					if nowNano-prev >= int64(10*time.Second) && lastQuotaErrLog.CompareAndSwap(prev, nowNano) {
						slog.WarnContext(r.Context(), "upload quota increment failed; failing open for counter",
							"tenant", user.TenantID, "counter", c.who, "err", err)
					}
					continue
				}
				if !allowedQuota {
					Problem429(w, "quota-exceeded", "Quota Exceeded",
						"Hourly upload quota exceeded for this "+c.who+". Please retry after the next window start.", quotaRetryAfter)
					return r, false
				}
			}
		}
	}

	return r, true
}
