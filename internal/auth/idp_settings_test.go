package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// signInWith stores the provider and signs in through it. It returns the error code of the answer ("" when the person is
// in), the session cookie and the authorization request.
func (e *env) signInWith(t *testing.T, change func(*domain.IdentityProvider)) (string, *http.Cookie, url.Values) {
	t.Helper()
	p := domain.IdentityProvider{TenantID: &e.tenant, Name: "corp", Type: domain.IdPOIDC, Spec: domain.IdentityProviderSpec{
		Type: domain.IdPOIDC, OIDC: &domain.IdPOIDCConfig{Issuer: e.idp.srv.URL, ClientID: "rampart"}}}
	change(&p)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SaveIdentityProvider(context.Background(), p.TenantID, p); err != nil {
		t.Fatal(err)
	}
	rec := e.do("GET", "/auth/login?tenant=default&idp=corp", nil, nil)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	e.idp.challenge, e.idp.nonce = q.Get("code_challenge"), q.Get("nonce")
	cb := e.do("GET", "/auth/oidc/corp/callback?code=abc&state="+url.QueryEscape(q.Get("state")), rec.Result().Cookies(), nil)
	back, _ := url.Parse(cb.Header().Get("Location"))
	for _, c := range cb.Result().Cookies() {
		if c.Name == "rampart_session" && c.Value != "" {
			return back.Query().Get("error"), c, q
		}
	}
	if back.Query().Get("error") == "" {
		t.Fatalf("no session and no error: %d %s", cb.Code, cb.Body.String())
	}
	return back.Query().Get("error"), nil, q
}

// Who a provider's settings let in, through the real sign-in (D227). The fake provider's person is alice@example.com,
// verified, in the group devs.
func TestProviderSettings_DecideWhoSignsIn(t *testing.T) {
	no := false
	for name, c := range map[string]struct {
		change func(*domain.IdentityProvider)
		claims map[string]any
		want   string
	}{
		"no setting":                      {func(*domain.IdentityProvider) {}, nil, ""},
		"an allowed domain":               {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"example.com"} }, nil, ""},
		"another domain":                  {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, nil, "domain_not_allowed"},
		"the group":                       {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "devs" }, nil, ""},
		"another group":                   {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "admins" }, nil, "group_required"},
		"a claimed domain with no status": {func(p *domain.IdentityProvider) { p.Spec.Login.EmailDomains = []string{"example.com"} }, nil, "domain_unverified"},
		"new people not let in":           {func(p *domain.IdentityProvider) { p.Spec.Provisioning.JIT = &no }, nil, "no_access"},
		"an unverified address":           {func(*domain.IdentityProvider) {}, map[string]any{"email_verified": false}, "email_unverified"},
		"an unverified address, accepted": {func(p *domain.IdentityProvider) { p.Spec.OIDC.RequireEmailVerified = &no }, map[string]any{"email_verified": false}, ""},
		"the group, checked before the filter": {func(p *domain.IdentityProvider) {
			p.Spec.Login.RequireGroup = "devs"
			p.Spec.Provisioning.GroupFilter = "^nothing$"
		}, nil, ""},
		"the address in another claim": {func(p *domain.IdentityProvider) {
			p.Spec.OIDC.Claims.Email = "upn"
			p.Spec.Login.AllowedDomains = []string{"acme.com"}
		}, map[string]any{"upn": "alice@acme.com"}, ""},
		"a stronger sign-in, given":     {func(p *domain.IdentityProvider) { p.Spec.OIDC.AcrValues = []string{"mfa", "phr"} }, map[string]any{"acr": "phr"}, ""},
		"a stronger sign-in, not given": {func(p *domain.IdentityProvider) { p.Spec.OIDC.AcrValues = []string{"mfa"} }, map[string]any{"acr": "pwd"}, "acr_not_met"},
		"a stronger sign-in, not said":  {func(p *domain.IdentityProvider) { p.Spec.OIDC.AcrValues = []string{"mfa"} }, nil, "acr_not_met"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, auth.RolePolicy{DefaultRole: auth.RoleViewer})
			for k, v := range c.claims {
				e.idp.claims[k] = v
			}
			code, sess, _ := e.signInWith(t, c.change)
			if code != c.want || (sess != nil) != (c.want == "") {
				t.Errorf("got error %q, session %v; want %q", code, sess != nil, c.want)
			}
		})
	}
}

func TestProviderSettings_AskForTheAuthenticationContext(t *testing.T) {
	e := newEnv(t, auth.RolePolicy{DefaultRole: auth.RoleViewer})
	e.idp.claims["acr"] = "mfa"
	if _, _, q := e.signInWith(t, func(p *domain.IdentityProvider) { p.Spec.OIDC.AcrValues = []string{"mfa", "phr"} }); q.Get("acr_values") != "mfa phr" {
		t.Errorf("acr_values: %q", q.Get("acr_values"))
	}
	if _, _, q := e.signInWith(t, func(*domain.IdentityProvider) {}); q.Has("acr_values") {
		t.Error("acr_values must not be sent when none is set")
	}
}

// jit: false keeps new people out, and lets the members in with the role they hold.
func TestProviderSettings_WithoutJITMembersStillSignIn(t *testing.T) {
	no := false
	e := newEnv(t, auth.RolePolicy{DefaultRole: auth.RoleViewer})
	if code, _, _ := e.signInWith(t, func(*domain.IdentityProvider) {}); code != "" {
		t.Fatal(code)
	}
	if code, _, _ := e.signInWith(t, func(p *domain.IdentityProvider) { p.Spec.Provisioning.JIT = &no }); code != "" {
		t.Errorf("a member must still sign in: %q", code)
	}
	e.idp.claims["sub"] = "u-2"
	if code, _, _ := e.signInWith(t, func(p *domain.IdentityProvider) { p.Spec.Provisioning.JIT = &no }); code != "no_access" {
		t.Errorf("someone new must not: %q", code)
	}
}

// The filter and the prefix decide the groups that give a role.
func TestProviderSettings_FilterAndStripTheGroupsThatGiveARole(t *testing.T) {
	policy := auth.RolePolicy{DefaultRole: auth.RoleViewer, Bindings: []auth.Binding{
		{Kind: "group", Name: "ops", Role: auth.RoleAdmin}, {Kind: "group", Name: "hr", Role: auth.RoleTriager}}}
	role := func(change func(*domain.IdentityProvider)) string {
		e := newEnv(t, policy)
		e.idp.claims["groups"] = []string{"rampart-ops", "hr"}
		_, sess, _ := e.signInWith(t, change)
		if sess == nil {
			t.Fatal("no session")
		}
		body := e.do("GET", "/api/v1/me", []*http.Cookie{sess}, nil).Body.String()
		for _, r := range []string{"admin", "triager", "viewer"} {
			if strings.Contains(body, `"role":"`+r+`"`) {
				return r
			}
		}
		return body
	}
	if got := role(func(*domain.IdentityProvider) {}); got != "triager" {
		t.Errorf("no setting: %s", got)
	}
	if got := role(func(p *domain.IdentityProvider) { p.Spec.Provisioning.GroupFilter = "^rampart-" }); got != "viewer" {
		t.Errorf("filtered: %s", got)
	}
	if got := role(func(p *domain.IdentityProvider) {
		p.Spec.Provisioning = domain.IdPProvisioningConfig{GroupFilter: "^rampart-", StripGroupPrefix: "rampart-"}
	}); got != "admin" {
		t.Errorf("filtered and stripped: %s", got)
	}
}

// A provider can only shorten the server's timeouts (8 h idle, 24 h absolute).
func TestProviderSettings_SessionTimeouts(t *testing.T) {
	alive := func(e *env, c *http.Cookie, after time.Duration) bool {
		e.now = e.now.Add(after)
		return e.do("GET", "/auth/session", []*http.Cookie{c}, nil).Code == http.StatusOK
	}
	with := func(idle, absolute string) (*env, *http.Cookie) {
		e := newEnv(t, auth.RolePolicy{DefaultRole: auth.RoleViewer})
		_, c, _ := e.signInWith(t, func(p *domain.IdentityProvider) {
			p.Spec.Session = domain.IdPSessionConfig{IdleTimeout: idle, AbsoluteTimeout: absolute}
		})
		return e, c
	}
	e, c := with("30m", "")
	for range 2 { // activity extends it
		if !alive(e, c, 29*time.Minute) {
			t.Fatal("the session ended before 30 minutes of silence")
		}
	}
	if alive(e, c, 31*time.Minute) {
		t.Error("the idle timeout of the provider must end the session after 30 minutes of silence")
	}
	e, c = with("", "2h")
	if !alive(e, c, 119*time.Minute) || alive(e, c, 2*time.Minute) {
		t.Error("the absolute timeout of the provider must end the session after 2 hours, used or not")
	}
	e, c = with("20h", "")
	if !alive(e, c, 7*time.Hour) || alive(e, c, 9*time.Hour) {
		t.Error("the provider must not lengthen the idle timeout of the server")
	}
	e, c = with("", "100h")
	for range 3 {
		if !alive(e, c, 7*time.Hour) {
			t.Fatal("ended too soon")
		}
	}
	if alive(e, c, 4*time.Hour) {
		t.Error("the provider must not lengthen the absolute timeout of the server")
	}
}

// Changing tenant is not a sign-in: the session keeps its end and its idle timeout.
func TestTenantSwitch_GivesNoMoreTime(t *testing.T) {
	e := newEnv(t, auth.RolePolicy{DefaultRole: auth.RoleViewer})
	ctx := context.Background()
	other := domain.NewID()
	_ = e.store.CreateTenant(ctx, &domain.Tenant{ID: other, Slug: "other", DisplayName: "Other"})
	_, c, _ := e.signInWith(t, func(p *domain.IdentityProvider) { // only people of a server-wide provider can switch (D212)
		p.TenantID = nil
		p.Spec.Session = domain.IdPSessionConfig{IdleTimeout: "1h", AbsoluteTimeout: "3h"}
	})
	if c == nil {
		t.Fatal("no session")
	}
	principal := func(c *http.Cookie) *auth.SessionPrincipal {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(c)
		p, err := e.sm.Principal(r)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	before := principal(c)
	_ = e.store.UpsertMember(ctx, other, before.Session.UserID, auth.RoleViewer)
	e.now = e.now.Add(50 * time.Minute)
	req := httptest.NewRequest("POST", "/auth/tenant", strings.NewReader(`{"tenant":"other"}`))
	req.AddCookie(c)
	req.Header.Set("X-CSRF-Token", e.sm.CSRFToken(before.Session.ID))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("switch: %d %s", rec.Code, rec.Body.String())
	}
	var fresh *http.Cookie
	for _, k := range rec.Result().Cookies() {
		if k.Name == "rampart_session" {
			fresh = k
		}
	}
	after := principal(fresh)
	if after.Session.TenantID != other || after.Session.Idle != time.Hour {
		t.Errorf("tenant %s, idle %s", after.Session.TenantID, after.Session.Idle)
	}
	if d := after.Session.ExpiresAt.Sub(before.Session.ExpiresAt).Abs(); d > time.Second {
		t.Errorf("the switch moved the end of the session by %s", d)
	}
}

// The list of tenants of a server-wide provider is read again when the person comes back from it.
func TestClusterProvider_TenantRemovedDuringTheSignIn(t *testing.T) {
	e := newEnv(t, auth.RolePolicy{DefaultRole: auth.RoleViewer})
	p := domain.IdentityProvider{Name: "corp", Type: domain.IdPOIDC, Spec: domain.IdentityProviderSpec{
		Type: domain.IdPOIDC, AllowedTenants: []string{"default"}, OIDC: &domain.IdPOIDCConfig{Issuer: e.idp.srv.URL, ClientID: "rampart"}}}
	_ = e.store.SaveIdentityProvider(context.Background(), nil, p)
	rec := e.do("GET", "/auth/login?tenant=default&idp=corp", nil, nil)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	e.idp.challenge, e.idp.nonce = loc.Query().Get("code_challenge"), loc.Query().Get("nonce")
	p.Spec.AllowedTenants = []string{"acme"}
	_ = e.store.SaveIdentityProvider(context.Background(), nil, p)
	cb := e.do("GET", "/auth/oidc/corp/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")), rec.Result().Cookies(), nil)
	if !strings.Contains(cb.Header().Get("Location"), "error=no_access") {
		t.Errorf("got %d %s", cb.Code, cb.Header().Get("Location"))
	}
}

// The settings hold for SAML as for OIDC: both end in the same function.
func TestProviderSettings_HoldForSAML(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*domain.IdentityProvider)
		want   string
	}{
		"allowed":        {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"example.com"} }, ""},
		"another domain": {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "domain_not_allowed"},
		"in the group":   {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "devs" }, ""},
		"another group":  {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "admins" }, "group_required"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSAMLEnvWith(t, c.change)
			reqID, relay, cookies := e.start(t)
			to, sess := e.post(buildSAMLResponse(t, e.idpKey, samlResponseOpts{requestID: reqID, signAssertion: true, email: "alice@example.com", groups: []string{"devs"}}), relay, cookies)
			if c.want == "" && sess == nil || c.want != "" && (sess != nil || !strings.Contains(to, "error="+c.want)) {
				t.Errorf("went to %q, session %v; want %q", to, sess != nil, c.want)
			}
		})
	}
}
