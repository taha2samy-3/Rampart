package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"rampart/internal/domain"
)

func TestNewIdPHTTPClient_DisablesAmbientProxy(t *testing.T) {
	var proxied atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Store(true)
		http.Error(w, "should not be reached", http.StatusBadGateway)
	}))
	defer proxy.Close()

	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	client := NewIdPHTTPClient(2*time.Second, nil, false)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("NewIdPHTTPClient must not inherit Proxy from DefaultTransport")
	}

	// An RFC1918 destination must be blocked directly, never forwarded to the ambient proxy.
	_, err := client.Get("http://10.0.0.1/.well-known/openid-configuration")
	if !errors.Is(err, domain.ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked, got %v", err)
	}
	if proxied.Load() {
		t.Fatal("request was routed through ambient HTTP_PROXY")
	}
}
