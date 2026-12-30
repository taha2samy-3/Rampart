package ratelimit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"rampart/internal/config"
	"rampart/internal/ratelimit"
)

func TestDeviceEndpointsAreRateLimited(t *testing.T) {
	mw := ratelimit.NewMiddleware(config.LimitsConfig{APIPerSecond: 50}, nil, nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	var limited bool
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest("POST", "/auth/device/code", nil)
		req.RemoteAddr = "203.0.113.9:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected /auth/device/code to be rate limited after burst")
	}

	// Consent page GET /auth/device is also rate-limited, with its own bucket.
	var pageLimited bool
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest("GET", "/auth/device?user_code=ABCD-EFGH", nil)
		req.RemoteAddr = "203.0.113.10:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			pageLimited = true
			break
		}
	}
	if !pageLimited {
		t.Fatal("expected GET /auth/device to be rate limited after burst")
	}

	// Exhausting /auth/device/token must not block /auth/device/verify from the same IP.
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest("POST", "/auth/device/token", nil)
		req.RemoteAddr = "203.0.113.11:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	vreq := httptest.NewRequest("POST", "/auth/device/verify", nil)
	vreq.RemoteAddr = "203.0.113.11:1234"
	vrec := httptest.NewRecorder()
	handler.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusOK {
		t.Fatalf("expected /auth/device/verify to have a separate bucket from /token, got %d", vrec.Code)
	}
}

// An address that asks for codes as fast as it may needs longer to fill the table of requests (1000) than a code lives (15 minutes), so it
// cannot push out the code of somebody else.
func TestDeviceCodesAreAskedForSlowly(t *testing.T) {
	mw := ratelimit.NewMiddleware(config.LimitsConfig{APIPerSecond: 1000}, nil, nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	passed := func(path, addr string) (n int) {
		for range 100 {
			req := httptest.NewRequest("POST", path, nil)
			req.RemoteAddr = addr
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code == http.StatusOK {
				n++
			}
		}
		return n
	}
	start := time.Now()
	n := passed("/auth/device/code", "203.0.113.20:1")
	time.Sleep(600 * time.Millisecond) // at five a second, three more would pass now
	n += passed("/auth/device/code", "203.0.113.20:1")
	if most := 10 + int(time.Since(start).Seconds()) + 1; n < 10 || n > most {
		t.Errorf("%d codes at once, want the burst of 10 and one a second (at most %d)", n, most)
	}
	if n := passed("/auth/device/code", "203.0.113.21:1"); n < 10 {
		t.Errorf("another address got %d", n)
	}
}
