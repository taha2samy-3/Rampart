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
}
