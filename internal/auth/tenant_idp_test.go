package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

// twoTenants is a server with two tenants. Each has a SAML provider named "corp", and both providers give the same
// entity id: an entity id is only what a provider's metadata says of itself. The keys differ.
type twoTenants struct {
	*samlEnv
	st             *ingest.MemoryStore
	victim, evil   uuid.UUID
	evilKey        samlKey
	victimProvider *uuid.UUID
}

func newTwoTenants(t *testing.T, victimIdPOfServer bool) *twoTenants {
	t.Helper()
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	e := &twoTenants{st: st, victim: domain.NewID(), evil: domain.NewID(), evilKey: newSAMLKey(t)}
	key := newSAMLKey(t)
	for slug, id := range map[string]uuid.UUID{"default": e.victim, "evil": e.evil} {
		if err := st.CreateTenant(ctx, &domain.Tenant{ID: id, Slug: slug, DisplayName: slug}); err != nil {
			t.Fatal(err)
		}
	}
	save := func(owner *uuid.UUID, k samlKey) {
		if err := st.SaveIdentityProvider(ctx, owner, domain.IdentityProvider{ID: domain.NewID(), TenantID: owner, Name: "corp", Type: domain.IdPSAML,
			Spec: domain.IdentityProviderSpec{Type: domain.IdPSAML, SAML: &domain.IdPSAMLConfig{MetadataXML: k.metadata()}}}); err != nil {
			t.Fatal(err)
		}
	}
	if !victimIdPOfServer {
		e.victimProvider = &e.victim
	}
	save(e.victimProvider, key)
	save(&e.evil, e.evilKey)
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32)), Secure: true})
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	authn.SetSessions(sm)
	mux := http.NewServeMux()
	auth.NewHandlers(auth.HandlerDeps{Sessions: sm, Identity: st, Tenants: st, IdPs: st, Authn: authn,
		Policy: auth.RolePolicy{DefaultRole: auth.RoleViewer}, PublicURL: samlPublicURL, SAMLReplay: &memReplay{}}).RegisterRoutes(mux)
	e.samlEnv = &samlEnv{h: mux, idpKey: key}
	return e
}

func (e *twoTenants) signIn(t *testing.T, tenant, nameID, email string) *http.Cookie {
	t.Helper()
	key := e.idpKey
	if tenant == "evil" {
		key = e.evilKey
	}
	reqID, relay, cookies := e.startIn(t, tenant)
	loc, c := e.post(buildSAMLResponse(t, key, samlResponseOpts{requestID: reqID, signAssertion: true, nameID: nameID, email: email,
		audience: strings.Replace(samlAudience, "default", tenant, 1)}), relay, cookies)
	if c == nil {
		t.Fatalf("no session in %s: %s", tenant, loc)
	}
	return c
}

func (e *twoTenants) get(t *testing.T, c *http.Cookie, path string, into any) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), into) != nil {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
}

func (e *twoTenants) switchTo(t *testing.T, c *http.Cookie, tenant string) int {
	t.Helper()
	var s struct {
		CSRF string `json:"csrfToken"`
	}
	e.get(t, c, "/auth/session", &s)
	req := httptest.NewRequest("POST", "/auth/tenant", strings.NewReader(`{"tenant":"`+tenant+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.CSRF)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code
}

func (e *twoTenants) email(t *testing.T, c *http.Cookie) string {
	t.Helper()
	var me struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	e.get(t, c, "/api/v1/me", &me)
	return me.User.Email
}

// A tenant's provider that calls itself by the entity id of another tenant's provider, or of the server's, does not
// make its people that tenant's people (D212).
func TestTenantProvider_CannotVouchForAnotherTenantsPeople(t *testing.T) {
	for name, server := range map[string]bool{"the other tenant's provider": false, "the server's provider": true} {
		t.Run(name, func(t *testing.T) {
			e := newTwoTenants(t, server)
			alice := e.signIn(t, "default", "alice", "alice@example.com")
			fake := e.signIn(t, "evil", "alice", "boss@example.com")

			var tenants []struct{ Slug string }
			e.get(t, fake, "/api/v1/me/tenants", &tenants)
			if len(tenants) != 1 || tenants[0].Slug != "evil" {
				t.Errorf("the false alice belongs to %+v, want evil only", tenants)
			}
			if code := e.switchTo(t, fake, "default"); code != http.StatusForbidden {
				t.Errorf("the false alice entered the other tenant: %d", code)
			}
			if got := e.email(t, alice); got != "alice@example.com" {
				t.Errorf("the real alice's address is now %q", got)
			}
		})
	}
}

// The local administrator is a person row too, under a fixed issuer that a SAML provider could take as its entity id.
func TestTenantProvider_CannotBeTheLocalAdministrator(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	admin, _ := st.UpsertUser(ctx, auth.User{Issuer: auth.LocalIssuer, Subject: "admin", Name: "Local administrator"})
	evil := domain.NewID()
	_ = st.UpsertMember(ctx, evil, admin, auth.RoleAdmin)
	got, err := st.UpsertUser(ctx, auth.User{Issuer: auth.LocalIssuer, Subject: "admin", Tenant: evil})
	if err != nil || got == admin {
		t.Fatalf("a tenant's provider became the local administrator (%v)", err)
	}
	if role, member, _ := st.GetMemberRole(ctx, evil, got); member {
		t.Errorf("it took the local administrator's role %q", role)
	}
}

// A person who signed in before D212 keeps the role they hold in the provider's tenant, and only there; a membership
// removed afterwards does not come back at the next sign-in.
func TestTenantProvider_AKnownPersonKeepsTheirRoleHere(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	here, elsewhere := domain.NewID(), domain.NewID()
	old, _ := st.UpsertUser(ctx, auth.User{Issuer: "https://idp.test", Subject: "mona"})
	_ = st.UpsertMember(ctx, here, old, auth.RoleOwner)
	_ = st.UpsertMember(ctx, elsewhere, old, auth.RoleAdmin)

	now, _ := st.UpsertUser(ctx, auth.User{Issuer: "https://idp.test", Subject: "mona", Tenant: here})
	if role, _, _ := st.GetMemberRole(ctx, here, now); role != auth.RoleOwner {
		t.Errorf("the role here is %q, want owner", role)
	}
	if role, member, _ := st.GetMemberRole(ctx, elsewhere, now); member {
		t.Errorf("the role elsewhere came along: %q", role)
	}
	if again, _ := st.UpsertUser(ctx, auth.User{Issuer: "https://idp.test", Subject: "mona", Tenant: here}); again != now {
		t.Error("the second sign-in made another person")
	}
	if other, _ := st.UpsertUser(ctx, auth.User{Issuer: "https://idp.test", Subject: "mona", Tenant: elsewhere}); other == now {
		t.Error("two tenants' providers share a person")
	}
}

// People of the server's provider are shared by its tenants, as before: they can switch.
func TestServerProvider_PeopleStillSwitchTenant(t *testing.T) {
	e := newTwoTenants(t, true)
	c := e.signIn(t, "default", "alice", "alice@example.com")
	if code := e.switchTo(t, c, "evil"); code != http.StatusForbidden {
		t.Fatalf("not a member yet: %d", code)
	}
	id, _ := e.st.UpsertUser(context.Background(), auth.User{Issuer: samlIdPEntity, Subject: "alice", Email: "alice@example.com"})
	_ = e.st.UpsertMember(context.Background(), e.evil, id, auth.RoleViewer)
	if code := e.switchTo(t, c, "evil"); code != http.StatusNoContent {
		t.Errorf("a member of both tenants cannot switch: %d", code)
	}
}

// allowedTenants of the server's provider holds for a switch as it does for the sign-in.
func TestServerProvider_SwitchNeedsAnAllowedTenant(t *testing.T) {
	e, ctx := newTwoTenants(t, true), context.Background()
	c := e.signIn(t, "default", "alice", "alice@example.com")
	id, _ := e.st.UpsertUser(ctx, auth.User{Issuer: samlIdPEntity, Subject: "alice", Email: "alice@example.com"})
	_ = e.st.UpsertMember(ctx, e.evil, id, auth.RoleViewer)
	list, err := e.st.ListIdentityProviders(ctx, nil)
	if err != nil || len(list) != 1 {
		t.Fatalf("the server's provider: %v %v", list, err)
	}
	idp := list[0]
	for _, step := range []struct {
		allowed []string
		want    int
	}{{[]string{"default"}, http.StatusForbidden}, {[]string{"default", "evil"}, http.StatusNoContent}} {
		idp.Spec.AllowedTenants = step.allowed
		if err := e.st.SaveIdentityProvider(ctx, nil, idp); err != nil {
			t.Fatal(err)
		}
		if code := e.switchTo(t, c, "evil"); code != step.want {
			t.Errorf("allowed %v: %d, want %d", step.allowed, code, step.want)
		}
	}
}

// A session started through a tenant-scoped provider cannot switch to another tenant even if the same user id holds
// membership there, preventing tenant A's provider groups from leaking into tenant B (D212).
func TestTenantProvider_CannotSwitchEvenIfMemberElsewhere(t *testing.T) {
	e := newTwoTenants(t, false)
	c := e.signIn(t, "default", "alice", "alice@example.com")
	id, _ := e.st.UpsertUser(context.Background(), auth.User{Issuer: samlIdPEntity, Subject: "alice", Email: "alice@example.com", Tenant: e.victim})
	_ = e.st.UpsertMember(context.Background(), e.evil, id, auth.RoleViewer)
	if code := e.switchTo(t, c, "evil"); code != http.StatusForbidden {
		t.Errorf("tenant-scoped IdP session should not switch tenant, got %d", code)
	}
}

// A tenant-scoped provider named "default" must still be blocked from switching tenants (M1),
// and a missing IdP store fails closed for federated sessions.
func TestTenantProviderNamedDefault_AndNilIdPStore_CannotSwitch(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	victim, evil := domain.NewID(), domain.NewID()
	for slug, id := range map[string]uuid.UUID{"victim": victim, "evil": evil} {
		if err := st.CreateTenant(ctx, &domain.Tenant{ID: id, Slug: slug, DisplayName: slug}); err != nil {
			t.Fatal(err)
		}
	}
	tenantIdP := domain.IdentityProvider{
		ID: domain.NewID(), TenantID: &victim, Name: "default", Type: domain.IdPOIDC,
		Spec: domain.IdentityProviderSpec{Type: domain.IdPOIDC, OIDC: &domain.IdPOIDCConfig{Issuer: "https://idp.victim.test"}},
	}
	if err := st.SaveIdentityProvider(ctx, &victim, tenantIdP); err != nil {
		t.Fatal(err)
	}
	userID, _ := st.UpsertUser(ctx, auth.User{Issuer: "https://idp.victim.test", Subject: "alice", Email: "alice@victim.test", Tenant: victim})
	_ = st.UpsertMember(ctx, victim, userID, auth.RoleViewer)
	_ = st.UpsertMember(ctx, evil, userID, auth.RoleViewer)

	key := make([]byte, 32)
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: key, Absolute: time.Hour, Idle: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	authn.SetSessions(sm)
	cookieVal, _, err := sm.CreateFederated(ctx, victim, userID, auth.IdPLink{ID: tenantIdP.ID, Name: "default", Subject: "alice"}, "", []string{"admins"}, auth.SessionLimits{})
	if err != nil {
		t.Fatal(err)
	}

	for name, idps := range map[string]auth.IdPStore{"tenant-default-idp": st, "nil-idp-store": nil} {
		h := auth.NewHandlers(auth.HandlerDeps{
			Sessions: sm, Identity: st, Tenants: st, IdPs: idps, Authn: authn,
		})
		mux := http.NewServeMux()
		h.RegisterRoutes(mux)
		sreq := httptest.NewRequest("GET", "/auth/session", nil)
		sreq.AddCookie(&http.Cookie{Name: sm.CookieName(), Value: cookieVal})
		srec := httptest.NewRecorder()
		mux.ServeHTTP(srec, sreq)
		var sess struct {
			CSRFToken string `json:"csrfToken"`
		}
		_ = json.Unmarshal(srec.Body.Bytes(), &sess)

		req := httptest.NewRequest("POST", "/auth/tenant", strings.NewReader(`{"tenant":"evil"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		req.AddCookie(&http.Cookie{Name: sm.CookieName(), Value: cookieVal})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: expected 403 Forbidden, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}
}
