package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
)

func TestCanonicalBaseURLIgnoresSpoofedHostHeaders(t *testing.T) {
	h := NewHandlers(HandlerDeps{PublicURL: "https://rampart.example.com/"})
	req := httptest.NewRequest("GET", "/auth/login", nil)
	req.Host = "evil.example"
	req.Header.Set("X-Forwarded-Host", "attacker.example")
	req.Header.Set("X-Forwarded-Proto", "http")
	if got := h.canonicalBaseURL(req); got != "https://rampart.example.com" {
		t.Fatalf("canonicalBaseURL with PublicURL = %q, want https://rampart.example.com", got)
	}

	hNoPub := NewHandlers(HandlerDeps{})
	req2 := httptest.NewRequest("GET", "http://local.test/auth/device/code", nil)
	req2.Header.Set("X-Forwarded-Host", "evil.example")
	if got := hNoPub.canonicalBaseURL(req2); got != "http://local.test" {
		t.Fatalf("canonicalBaseURL without PublicURL = %q, want http://local.test", got)
	}

	reqBad := httptest.NewRequest("GET", "http://local.test/auth/device/code", nil)
	reqBad.Host = "evil.example/path"
	if got := hNoPub.canonicalBaseURL(reqBad); got != "" {
		t.Fatalf("expected empty base URL for malformed Host, got %q", got)
	}
}

func TestDeviceAuthPruningCapAndDeny(t *testing.T) {
	mgr := NewDeviceAuthManager(NewMemoryTokenStore())
	// Seed an expired entry; CreateDeviceCode must prune it before checking capacity.
	mgr.byDevice["old"] = &DeviceRequest{DeviceCode: "old", UserCode: "AAAA-BBBB", ExpiresAt: time.Now().UTC().Add(-time.Minute)}
	mgr.byUser["AAAA-BBBB"] = mgr.byDevice["old"]

	resp, err := mgr.CreateDeviceCode("my-cli", "read", "https://rampart.example.com")
	if err != nil {
		t.Fatalf("CreateDeviceCode failed: %v", err)
	}
	if _, exists := mgr.byDevice["old"]; exists {
		t.Fatal("expected expired entry to be pruned")
	}

	// Verify consent page displays client id, scope, role warning, and Deny button.
	h := NewHandlers(HandlerDeps{DeviceAuth: mgr})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	user := &ContextUser{Subject: "u@example.com", Email: "u@example.com", TenantID: domain.NewID(), Role: RoleAdmin}
	req := httptest.NewRequest("GET", "/auth/device?user_code="+url.QueryEscape(resp.UserCode), nil)
	req = req.WithContext(ContextWithUser(context.Background(), user))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{"my-cli", "read", "admin", `value="deny"`} {
		if !strings.Contains(body, want) {
			t.Errorf("device consent page missing %q:\n%s", want, body)
		}
	}

	// Deny through POST /auth/device/verify
	form := url.Values{"user_code": {resp.UserCode}, "action": {"deny"}}
	vreq := httptest.NewRequest("POST", "/auth/device/verify", strings.NewReader(form.Encode()))
	vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vreq = vreq.WithContext(ContextWithUser(context.Background(), user))
	vrec := httptest.NewRecorder()
	mux.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusOK {
		t.Fatalf("expected 200 on deny, got %d: %s", vrec.Code, vrec.Body.String())
	}
	if _, err := mgr.PollToken(resp.DeviceCode, "my-cli"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after deny, got %v", err)
	}

	// Deny cannot be bypassed by posting verify without action=deny (H1).
	resp2, err := mgr.CreateDeviceCode("my-cli", "read", "https://rampart.example.com")
	if err != nil {
		t.Fatalf("CreateDeviceCode(2) failed: %v", err)
	}
	if err := mgr.DenyUserCode(resp2.UserCode); err != nil {
		t.Fatalf("DenyUserCode(2) failed: %v", err)
	}
	bypassForm := url.Values{"user_code": {resp2.UserCode}}
	breq := httptest.NewRequest("POST", "/auth/device/verify", strings.NewReader(bypassForm.Encode()))
	breq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	breq = breq.WithContext(ContextWithUser(context.Background(), user))
	brec := httptest.NewRecorder()
	mux.ServeHTTP(brec, breq)
	if brec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when approving denied code, got %d: %s", brec.Code, brec.Body.String())
	}
	if err := mgr.VerifyUserCode(context.Background(), resp2.UserCode, user); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied from VerifyUserCode on denied code, got %v", err)
	}

	// Denying an already-approved code must fail (H1/L4).
	resp3, err := mgr.CreateDeviceCode("my-cli", "read", "https://rampart.example.com")
	if err != nil {
		t.Fatalf("CreateDeviceCode(3) failed: %v", err)
	}
	if err := mgr.VerifyUserCode(context.Background(), resp3.UserCode, user); err != nil {
		t.Fatalf("VerifyUserCode(3) failed: %v", err)
	}
	if err := mgr.DenyUserCode(resp3.UserCode); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant when denying approved code, got %v", err)
	}

	// Capacity limit returns ErrTooManyRequests (HTTP 429 on handler).
	for i := 0; i < maxPendingDeviceCodes; i++ {
		code := string(rune('a'+(i%26))) + "-" + strings.Repeat("x", 4)
		key := url.QueryEscape(code) + "-" + time.Now().UTC().Format("150405.000000000") + "-" + string(rune(i))
		mgr.byDevice[key] = &DeviceRequest{DeviceCode: key, UserCode: key, ExpiresAt: time.Now().UTC().Add(10 * time.Minute)}
	}
	if _, err := mgr.CreateDeviceCode("cli", "read", "https://rampart.example.com"); !errors.Is(err, ErrTooManyRequests) {
		t.Fatalf("expected ErrTooManyRequests at capacity, got %v", err)
	}
}

func TestMiddlewareNeverGrantsAnonymousAdmin(t *testing.T) {
	authn := NewAuthenticatorWithStore(NewMemoryTokenStore())
	handler := authn.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unauthenticated request must never reach handler")
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/findings", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", rec.Code)
	}
}

func TestOIDCRedirectURLAndTruncateSafety(t *testing.T) {
	h := NewHandlers(HandlerDeps{})
	reqBad := httptest.NewRequest("GET", "http://local.test/auth/login", nil)
	reqBad.Host = "evil.example/path"
	if got := h.oidcRedirectURL(reqBad, "corp"); got != "" {
		t.Fatalf("expected empty oidcRedirectURL for malformed Host, got %q", got)
	}
	if got := truncate("ééé", 3); got != "é" {
		t.Fatalf("truncate split UTF-8 rune: got %q (%x)", got, got)
	}
}
