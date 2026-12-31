package clientip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// D84: X-Forwarded-For is believed only from a trusted proxy, and read from the right.
func TestOfTrustsOnlyConfiguredProxies(t *testing.T) {
	defer SetTrusted(nil)
	req := func(remote, xff string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	SetTrusted(nil)
	if got := Of(req("203.0.113.7:4000", "1.2.3.4")); got != "203.0.113.7" {
		t.Errorf("no trusted proxy: a forwarded header must be ignored, got %s", got)
	}
	SetTrusted([]string{"10.0.0.0/8"})
	if got := Of(req("10.1.2.3:4000", "198.51.100.9")); got != "198.51.100.9" {
		t.Errorf("behind the ingress: want the client, got %s", got)
	}
	if got := Of(req("10.1.2.3:4000", "6.6.6.6, 198.51.100.9, 10.4.4.4")); got != "198.51.100.9" {
		t.Errorf("a forged leftmost entry must not be believed, got %s", got)
	}
	if got := Of(req("203.0.113.7:4000", "1.2.3.4")); got != "203.0.113.7" {
		t.Errorf("an untrusted peer's header must be ignored, got %s", got)
	}
}
