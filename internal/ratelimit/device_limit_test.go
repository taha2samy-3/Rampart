package ratelimit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
