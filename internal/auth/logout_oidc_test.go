package auth_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

const bclEvent = "http://schemas.openid.net/event/backchannel-logout"

// fedOIDC is a Rampart with one tenant's OIDC provider, "okta", signed in through the fake provider (D199).
type fedOIDC struct {
	h      http.Handler
	idp    *fakeIdP
	st     *ingest.MemoryStore
	tenant uuid.UUID
	prov   domain.IdentityProvider
	logs   *bytes.Buffer
}

type fedOIDCOpts struct {
	noRevoker  bool
	noBackchan bool
}

func newFedOIDC(t *testing.T, o fedOIDCOpts) *fedOIDC {
	t.Helper()
	f := newFakeIdP(t)
	f.claims["sid"] = "sid-1"
	st := ingest.NewMemoryStore()
	ctx := context.Background()
	tenant := domain.NewID()
	_ = st.CreateTenant(ctx, &domain.Tenant{ID: tenant, Slug: "default", DisplayName: "Default"})
	_ = st.CreateTenant(ctx, &domain.Tenant{ID: domain.NewID(), Slug: "other", DisplayName: "Other"})
	prov := domain.IdentityProvider{
		ID: domain.NewID(), TenantID: &tenant, Name: "okta", DisplayName: "Okta", Type: domain.IdPOIDC,
		Spec: domain.IdentityProviderSpec{Type: domain.IdPOIDC, OIDC: &domain.IdPOIDCConfig{
			Issuer: f.srv.URL, ClientID: "rampart", ClientSecret: "s", BackchannelLogout: !o.noBackchan,
		}},
	}
	if err := st.SaveIdentityProvider(ctx, &tenant, prov); err != nil {
		t.Fatal(err)
	}
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	authn.SetSessions(sm)
	logs := &bytes.Buffer{}
	deps := auth.HandlerDeps{
		Sessions: sm, Identity: st, Tenants: st, IdPs: st, Authn: authn,
		IdPHTTPClient: f.srv.Client(),
		Policy:        auth.RolePolicy{DefaultRole: auth.RoleViewer},
		PublicURL:     "https://rampart.test", SAMLReplay: &memReplay{}, Audit: st,
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
	}
	if !o.noRevoker {
		deps.Revoker = st
	}
	h := auth.NewHandlers(deps)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return &fedOIDC{h: mux, idp: f, st: st, tenant: tenant, prov: prov, logs: logs}
}

func (e *fedOIDC) do(method, target string, form url.Values, cookies []*http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// signIn signs in through "okta" with the given sid and returns the session cookie.
func (e *fedOIDC) signIn(t *testing.T, sid string) *http.Cookie {
	t.Helper()
	if sid == "" {
		delete(e.idp.claims, "sid")
	} else {
		e.idp.claims["sid"] = sid
	}
	rec := e.do("GET", "/auth/login?idp=okta&tenant=default", nil, nil, nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	e.idp.challenge, e.idp.nonce = q.Get("code_challenge"), q.Get("nonce")
	cb := e.do("GET", "/auth/oidc/okta/callback?code=abc&state="+url.QueryEscape(q.Get("state")), nil, rec.Result().Cookies(), nil)
	for _, c := range cb.Result().Cookies() {
		if c.Name == "rampart_session" && c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session: %d %s %s", cb.Code, cb.Header().Get("Location"), e.logs.String())
	return nil
}

func (e *fedOIDC) alive(c *http.Cookie) bool {
	return e.do("GET", "/auth/session", nil, []*http.Cookie{c}, nil).Code == http.StatusOK
}

func (e *fedOIDC) csrf(t *testing.T, c *http.Cookie) string {
	t.Helper()
	var body struct {
		CSRFToken string `json:"csrfToken"`
	}
	rec := e.do("GET", "/auth/session", nil, []*http.Cookie{c}, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.CSRFToken == "" {
		t.Fatalf("no CSRF token: %d %s", rec.Code, rec.Body.String())
	}
	return body.CSRFToken
}

func (e *fedOIDC) logout(t *testing.T, c *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return e.do("POST", "/auth/logout", nil, []*http.Cookie{c}, map[string]string{"X-CSRF-Token": e.csrf(t, c)})
}

// logoutToken mints a logout token signed by key (the provider's when nil); mut changes the claims first.
func (e *fedOIDC) logoutToken(t *testing.T, key *rsa.PrivateKey, mut func(map[string]any)) string {
	t.Helper()
	if key == nil {
		key = e.idp.key
	}
	cl := map[string]any{
		"iss": e.idp.srv.URL, "aud": "rampart", "iat": time.Now().Unix(), "jti": uuid.NewString(),
		"sub": "u-1", "sid": "sid-1", "events": map[string]any{bclEvent: map[string]any{}},
	}
	if mut != nil {
		mut(cl)
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("logout+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(sig).Claims(cl).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e *fedOIDC) backchannel(token, query string) *httptest.ResponseRecorder {
	return e.do("POST", "/auth/oidc/okta/backchannel-logout"+query, url.Values{"logout_token": {token}}, nil, nil)
}

func TestOIDCLogoutGoesToTheProviderWithTheIDTokenHint(t *testing.T) {
	e := newFedOIDC(t, fedOIDCOpts{})
	e.idp.endSession = e.idp.srv.URL + "/logout?ui=1"
	c := e.signIn(t, "sid-1")
	idToken := e.idp.lastIDToken

	// The ID token is stored sealed: nothing in the session record reads as the token.
	rec := e.logout(t, c)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		RedirectTo string `json:"redirectTo"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	u, err := url.Parse(out.RedirectTo)
	if err != nil || u.Scheme+"://"+u.Host+u.Path != e.idp.srv.URL+"/logout" {
		t.Fatalf("redirectTo %q: want the provider's end_session_endpoint", out.RedirectTo)
	}
	q := u.Query()
	if q.Get("id_token_hint") != idToken || idToken == "" {
		t.Errorf("id_token_hint is not the ID token of the sign-in")
	}
	if q.Get("client_id") != "rampart" || q.Get("post_logout_redirect_uri") != "https://rampart.test/" || q.Get("ui") != "1" {
		t.Errorf("logout request: %v", q)
	}
	if e.alive(c) {
		t.Error("the session survived the logout")
	}
	cleared := false
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "rampart_session" && ck.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("the session cookie was not cleared")
	}
}

func TestOIDCLogoutStaysLocalWhenTheProviderCannotTakeIt(t *testing.T) {
	t.Run("no end_session_endpoint", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		c := e.signIn(t, "sid-1")
		if rec := e.logout(t, c); rec.Code != http.StatusNoContent {
			t.Fatalf("logout: %d %s", rec.Code, rec.Body.String())
		}
		if e.alive(c) {
			t.Error("the session survived")
		}
	})
	t.Run("plain http endpoint off loopback", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		e.idp.endSession = "http://idp.example.com/logout"
		c := e.signIn(t, "sid-1")
		if rec := e.logout(t, c); rec.Code != http.StatusNoContent {
			t.Fatalf("an http end_session_endpoint off loopback must not be followed: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("provider replaced since the sign-in", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		e.idp.endSession = e.idp.srv.URL + "/logout"
		c := e.signIn(t, "sid-1")
		_ = e.st.DeleteIdentityProvider(context.Background(), &e.tenant, "okta")
		replaced := e.prov
		replaced.ID = domain.NewID()
		if err := e.st.SaveIdentityProvider(context.Background(), &e.tenant, replaced); err != nil {
			t.Fatal(err)
		}
		if rec := e.logout(t, c); rec.Code != http.StatusNoContent {
			t.Fatalf("a replaced provider must not get the logout: %d %s", rec.Code, rec.Body.String())
		}
		if e.alive(c) {
			t.Error("the session survived")
		}
	})
}

func TestOIDCBackchannelLogoutEndsTheSession(t *testing.T) {
	e := newFedOIDC(t, fedOIDCOpts{})
	c := e.signIn(t, "sid-1")
	tok := e.logoutToken(t, nil, nil)
	rec := e.backchannel(tok, "?tenant=default")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("back-channel logout: %d %q %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	if e.alive(c) {
		t.Fatal("the session survived the provider's logout")
	}
	// The same token again is a replay.
	if rec := e.backchannel(tok, "?tenant=default"); rec.Code != http.StatusBadRequest {
		t.Errorf("a replayed logout token: %d", rec.Code)
	}
	if !strings.Contains(e.logs.String(), "replayed") {
		t.Error("the replay was not logged")
	}
}

func TestOIDCBackchannelLogoutBySubOrSid(t *testing.T) {
	t.Run("sid ends only that session", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		a := e.signIn(t, "sid-a")
		b := e.signIn(t, "sid-b")
		tok := e.logoutToken(t, nil, func(m map[string]any) { delete(m, "sub"); m["sid"] = "sid-a" })
		if rec := e.backchannel(tok, "?tenant=default"); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if e.alive(a) || !e.alive(b) {
			t.Errorf("sid-a alive=%v (want false), sid-b alive=%v (want true)", e.alive(a), e.alive(b))
		}
	})
	t.Run("sub ends every session of the person", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		a := e.signIn(t, "sid-a")
		b := e.signIn(t, "")
		tok := e.logoutToken(t, nil, func(m map[string]any) { delete(m, "sid") })
		if rec := e.backchannel(tok, "?tenant=default"); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if e.alive(a) || e.alive(b) {
			t.Error("a session of the subject survived")
		}
	})
	t.Run("sub and sid must both match", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		a := e.signIn(t, "sid-a")
		tok := e.logoutToken(t, nil, func(m map[string]any) { m["sub"] = "someone-else"; m["sid"] = "sid-a" })
		if rec := e.backchannel(tok, "?tenant=default"); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if !e.alive(a) {
			t.Error("another subject's token ended the session")
		}
	})
	t.Run("an unknown session is not an error", func(t *testing.T) {
		e := newFedOIDC(t, fedOIDCOpts{})
		a := e.signIn(t, "sid-a")
		tok := e.logoutToken(t, nil, func(m map[string]any) { m["sid"] = "sid-gone" })
		if rec := e.backchannel(tok, "?tenant=default"); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if !e.alive(a) {
			t.Error("a token for another sid ended the session")
		}
	})
}

func TestOIDCBackchannelLogoutRefusals(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		key   *rsa.PrivateKey
		mut   func(map[string]any)
		query string
		raw   string
		desc  string // the error_description; default: the token is not valid
		setup func(*testing.T, *fedOIDC)
	}{
		{name: "no events", mut: func(m map[string]any) { delete(m, "events") }},
		{name: "events without the logout event", mut: func(m map[string]any) { m["events"] = map[string]any{"x": map[string]any{}} }},
		{name: "event that is not an object", mut: func(m map[string]any) { m["events"] = map[string]any{bclEvent: "yes"} }},
		{name: "nonce present", mut: func(m map[string]any) { m["nonce"] = "n" }},
		{name: "neither sub nor sid", mut: func(m map[string]any) { delete(m, "sub"); delete(m, "sid") }},
		{name: "no jti", mut: func(m map[string]any) { delete(m, "jti") }},
		{name: "no iat", mut: func(m map[string]any) { delete(m, "iat") }},
		{name: "iat ten minutes old", mut: func(m map[string]any) { m["iat"] = time.Now().Add(-10 * time.Minute).Unix() }},
		{name: "iat ten minutes ahead", mut: func(m map[string]any) { m["iat"] = time.Now().Add(10 * time.Minute).Unix() }},
		{name: "expired", mut: func(m map[string]any) { m["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{name: "another audience", mut: func(m map[string]any) { m["aud"] = "someone-else" }},
		{name: "another issuer", mut: func(m map[string]any) { m["iss"] = "https://evil.example.com" }},
		{name: "signed by another key", key: other},
		{name: "an ID token", mut: func(m map[string]any) {
			delete(m, "events")
			m["nonce"] = "n"
			m["exp"] = time.Now().Add(time.Hour).Unix()
		}},
		{name: "not a JWT", raw: "not.a.jwt"},
		{name: "empty", raw: "-", desc: "logout_token is required"},
		{name: "unknown tenant", query: "?tenant=nope", desc: "unknown tenant"},
		{name: "another tenant's address", query: "?tenant=other", desc: "unknown identity provider"},
		{name: "no tenant: a tenant's provider is not cluster-wide", query: "-", desc: "unknown identity provider"},
		{name: "a tenant's address never reaches a cluster-wide provider of the same name", query: "?tenant=other", desc: "unknown identity provider",
			setup: func(t *testing.T, e *fedOIDC) {
				cluster := e.prov
				cluster.ID, cluster.TenantID = domain.NewID(), nil
				if err := e.st.SaveIdentityProvider(context.Background(), nil, cluster); err != nil {
					t.Fatal(err)
				}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newFedOIDC(t, fedOIDCOpts{})
			sess := e.signIn(t, "sid-1")
			if c.setup != nil {
				c.setup(t, e)
			}
			tok := c.raw
			switch tok {
			case "":
				tok = e.logoutToken(t, c.key, c.mut)
			case "-":
				tok = ""
			}
			q := c.query
			switch q {
			case "":
				q = "?tenant=default"
			case "-":
				q = ""
			}
			rec := e.backchannel(tok, q)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("want 400, got %d %s", rec.Code, rec.Body.String())
			}
			var body map[string]string
			desc := c.desc
			if desc == "" {
				desc = "the logout token is not valid"
			}
			if json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["error"] != "invalid_request" || body["error_description"] != desc {
				t.Errorf("the error body: %s, want description %q", rec.Body.String(), desc)
			}
			if !e.alive(sess) {
				t.Error("a refused logout token ended the session")
			}
		})
	}
}

func TestOIDCBackchannelLogoutNeedsItTurnedOnAndARevoker(t *testing.T) {
	e := newFedOIDC(t, fedOIDCOpts{noBackchan: true})
	c := e.signIn(t, "sid-1")
	if rec := e.backchannel(e.logoutToken(t, nil, nil), "?tenant=default"); rec.Code != http.StatusBadRequest {
		t.Errorf("a provider without backchannelLogout: %d", rec.Code)
	}
	if !e.alive(c) {
		t.Error("the session ended")
	}

	e = newFedOIDC(t, fedOIDCOpts{noRevoker: true})
	c = e.signIn(t, "sid-1")
	if rec := e.backchannel(e.logoutToken(t, nil, nil), "?tenant=default"); rec.Code != http.StatusNotImplemented {
		t.Errorf("without a revoker: %d", rec.Code)
	}
	if !e.alive(c) {
		t.Error("the session ended")
	}
	if rec := e.do("GET", "/auth/oidc/okta/backchannel-logout", nil, nil, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rec.Code)
	}
}

func TestOIDCBackchannelLogoutIsAudited(t *testing.T) {
	e := newFedOIDC(t, fedOIDCOpts{})
	e.signIn(t, "sid-1")
	if rec := e.backchannel(e.logoutToken(t, nil, nil), "?tenant=default"); rec.Code != http.StatusOK {
		t.Fatalf("%d", rec.Code)
	}
	found := false
	for _, ev := range e.st.AuditEvents() {
		if ev.Action == "oidc_backchannel_logout" && ev.TenantID == e.tenant && ev.ResourceID == "okta" && ev.Actor == "idp:okta" {
			found = true
		}
	}
	if !found {
		t.Error("no audit record of the provider's logout")
	}
}

func TestSessionIDTokenIsSealedForItsSession(t *testing.T) {
	st := ingest.NewMemoryStore()
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tenant, user := domain.NewID(), domain.NewID()
	link := auth.IdPLink{ID: domain.NewID(), Name: "okta", Subject: "u-1", Session: "sid-1"}
	_, a, err := sm.CreateFederated(ctx, tenant, user, link, "header.payload.signature", nil, auth.SessionLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if a.IdP.ID != link.ID || a.IdP.Subject != "u-1" || a.IdP.Session != "sid-1" || len(a.IdP.Token) == 0 {
		t.Fatalf("link: %+v", a.IdP)
	}
	if bytes.Contains(a.IdP.Token, []byte("payload")) {
		t.Error("the ID token is stored readable")
	}
	if got, err := sm.OpenIDToken(a); err != nil || got != "header.payload.signature" {
		t.Errorf("open: %q %v", got, err)
	}
	_, b, _ := sm.CreateFederated(ctx, tenant, user, link, "other", nil, auth.SessionLimits{})
	moved := b
	moved.IdP.Token = a.IdP.Token
	if _, err := sm.OpenIDToken(moved); err == nil {
		t.Error("a token sealed for one session opened for another")
	}
	if got, err := sm.OpenIDToken(auth.SessionRecord{}); err != nil || got != "" {
		t.Errorf("no token: %q %v", got, err)
	}
	junk := a
	junk.IdP.Token = []byte{1, 2}
	if _, err := sm.OpenIDToken(junk); err == nil {
		t.Error("a short token opened")
	}
	// A local session carries no link, and a link without a provider id is dropped.
	_, local, _ := sm.Create(ctx, tenant, user)
	_, nolink, _ := sm.CreateFederated(ctx, tenant, user, auth.IdPLink{Name: "okta", Subject: "u"}, "tok", nil, auth.SessionLimits{})
	if local.IdP.Federated() || nolink.IdP.Federated() || len(nolink.IdP.Token) != 0 {
		t.Errorf("local %+v, without id %+v", local.IdP, nolink.IdP)
	}
	// Another server key does not open it.
	sm2, _ := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("z", 32))})
	if _, err := sm2.OpenIDToken(a); err == nil {
		t.Error("another key opened the token")
	}
}
