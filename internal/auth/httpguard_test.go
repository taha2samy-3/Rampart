package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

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

// A provider that a platform admin wrote may have a private address. A tenant's may not, and nobody's may be the address of cloud metadata.
func TestIdPClient_WhoMayHaveAPrivateAddress(t *testing.T) {
	tenant := domain.NewID()
	_, lan, _ := net.ParseCIDR("10.9.0.0/16")
	for name, c := range map[string]struct {
		tenant  *uuid.UUID
		url     string
		to      string
		blocked bool
	}{
		"platform, private":             {nil, "http://10.1.2.3:1/x", "http://10.1.2.3:1/x", false},
		"platform, another private one": {nil, "http://10.1.2.3:1/x", "http://10.1.2.4:1/x", true},
		"platform, in the allow list":   {nil, "https://idp.example", "http://10.9.0.1:1/x", false},
		"platform, metadata":            {nil, "http://169.254.169.254/x", "http://169.254.169.254/x", true},
		"platform, loopback":            {nil, "http://127.0.0.1:1/x", "http://127.0.0.1:1/x", true},
		"tenant, private":               {&tenant, "http://10.1.2.3:1/x", "http://10.1.2.3:1/x", true},
		"tenant, in the allow list":     {&tenant, "http://10.9.0.1:1/x", "http://10.9.0.1:1/x", true},
	} {
		h := &Handlers{HandlerDeps: HandlerDeps{IdPSSRFAllowlist: &domain.PlatformSSRFAllowlist{AllowedCIDRs: []*net.IPNet{lan}}}}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.to, nil)
		_, err := h.idpClient(&domain.IdentityProvider{TenantID: c.tenant}, c.url).Do(req)
		cancel()
		if errors.Is(err, domain.ErrSSRFBlocked) != c.blocked {
			t.Errorf("%s: %v", name, err)
		}
	}
	base := &domain.PlatformSSRFAllowlist{AllowedHosts: make([]string, 1, 8)}
	PlatformIdPAllowlist(base, "https://one.example")
	if got := PlatformIdPAllowlist(base, "https://two.example").AllowedHosts; len(base.AllowedHosts) != 1 || len(got) != 2 || got[1] != "two.example" {
		t.Errorf("one provider's host got into the list of all: %v %v", base.AllowedHosts, got)
	}
}
