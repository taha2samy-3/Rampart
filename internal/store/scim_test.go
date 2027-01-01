package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/scim"
	"rampart/internal/store"
)

const (
	scimToken    = "0123456789abcdef0123456789abcdef"
	scimUserURN  = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]`
	scimGroupURN = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"]`
)

// scimEnv is a tenant with a real sign-in, a provider that speaks both OIDC and SCIM, and PostgreSQL under all of it.
type scimEnv struct {
	*bindingEnv
	web    *httptest.Server
	issuer string
	claims map[string]any // of whoever signs in next
	nonce  string
	idp    string
	base   string // the provider's address
}

func newSCIMEnv(t *testing.T) *scimEnv {
	e := &scimEnv{bindingEnv: newBindingEnv(t), idp: "okta"}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := http.NewServeMux()
	is := httptest.NewTLSServer(issuer)
	t.Cleanup(is.Close)
	e.issuer = is.URL
	answer := func(v func() any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v())
		}
	}
	issuer.HandleFunc("/.well-known/openid-configuration", answer(func() any {
		return map[string]any{"issuer": is.URL, "authorization_endpoint": is.URL + "/authorize", "token_endpoint": is.URL + "/token", "jwks_uri": is.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}}
	}))
	issuer.HandleFunc("/jwks", answer(func() any {
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
	}))
	issuer.HandleFunc("/token", answer(func() any {
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
		raw, _ := jwt.Signed(sig).Claims(jwt.Claims{Issuer: is.URL, Audience: jwt.Audience{"rampart"}, IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}).
			Claims(map[string]any{"nonce": e.nonce, "email_verified": true}).Claims(e.claims).Serialize()
		return map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw}
	}))

	e.provider(&e.h.tenant, e.idp, scimToken, nil)
	mux := http.NewServeMux()
	open := func(_ uuid.UUID, _ string, sealed []byte) ([]byte, error) { return sealed, nil } // sealing has tests of its own
	auth.NewHandlers(auth.HandlerDeps{Sessions: e.sm, Identity: e.h.store, Tenants: e.h.store, IdPs: e.h.store, SCIM: e.h.store, OpenIdPSecrets: open, IdPHTTPClient: is.Client(), Policy: auth.RolePolicy{}}).RegisterRoutes(mux)
	scim.New(scim.Deps{Store: e.h.store, Tenants: e.h.store, IdPs: e.h.store, Audit: e.h.store, OpenIdPSecrets: open, PublicURL: "https://rampart.test"}).RegisterRoutes(mux)
	e.web = httptest.NewServer(mux)
	t.Cleanup(e.web.Close)
	e.base = "/scim/v2/" + e.slug + "/" + e.idp
	return e
}

func (e *scimEnv) provider(tenant *uuid.UUID, name, token string, change func(*domain.IdentityProvider)) {
	e.t.Helper()
	p := domain.IdentityProvider{TenantID: tenant, Name: name, Type: domain.IdPOIDC, Spec: domain.IdentityProviderSpec{Type: domain.IdPOIDC,
		OIDC:         &domain.IdPOIDCConfig{Issuer: e.issuer, ClientID: "rampart"},
		Provisioning: domain.IdPProvisioningConfig{SCIM: &domain.SCIMConfig{TokenSecretRef: &domain.SecretKeyRef{Name: "s", Key: "k"}}}}}
	p.SealedSecrets, _ = json.Marshal(domain.IdPSecrets{SCIMToken: token})
	if change != nil {
		change(&p)
	}
	if err := e.h.sys.SaveIdentityProvider(context.Background(), tenant, p); err != nil {
		e.t.Fatal(err)
	}
}

// ask sends one request as the provider and gives the answer.
func (e *scimEnv) ask(token, method, path, body string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.web.URL+path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/scim+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	if len(raw) == 0 {
		return res.StatusCode, nil
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/scim+json") {
		e.t.Fatalf("%s %s answered %d as %q: %s", method, path, res.StatusCode, ct, raw)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		e.t.Fatalf("%s: %v", raw, err)
	}
	return res.StatusCode, v
}

func (e *scimEnv) scim(method, path, body string, want int) map[string]any {
	e.t.Helper()
	code, got := e.ask(scimToken, method, e.base+path, body)
	if code != want {
		e.t.Fatalf("%s %s %s: %d %v, want %d", method, path, body, code, got, want)
	}
	return got
}

func (e *scimEnv) push(user string, active bool) string {
	e.t.Helper()
	return e.scim("POST", "/Users", fmt.Sprintf(`{%s,"userName":%q,"externalId":"ext-%s","emails":[{"value":%q,"type":"work","primary":true}],"active":%v}`, scimUserURN, user, user, user, active), 201)["id"].(string)
}

func (e *scimEnv) group(name string, members ...string) string {
	e.t.Helper()
	var m []string
	for _, id := range members {
		m = append(m, `{"value":"`+id+`"}`)
	}
	return e.scim("POST", "/Groups", fmt.Sprintf(`{%s,"displayName":%q,"members":[%s]}`, scimGroupURN, name, strings.Join(m, ",")), 201)["id"].(string)
}

// signIn is a person at the browser. It gives the code of the refusal, or who they are from then on.
func (e *scimEnv) signIn(idp, sub, email string, groups ...string) (string, person) {
	e.t.Helper()
	e.claims = map[string]any{"sub": sub, "email": email, "name": email, "groups": groups}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(to string, cookies []*http.Cookie) *http.Response {
		req, _ := http.NewRequest("GET", to, nil)
		for _, k := range cookies {
			req.AddCookie(k)
		}
		res, err := c.Do(req)
		if err != nil {
			e.t.Fatal(err)
		}
		_ = res.Body.Close()
		return res
	}
	res := get(e.web.URL+"/auth/login?tenant="+e.slug+"&idp="+idp, nil)
	loc, _ := url.Parse(res.Header.Get("Location"))
	e.nonce = loc.Query().Get("nonce")
	res = get(e.web.URL+"/auth/oidc/"+idp+"/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), res.Cookies())
	for _, k := range res.Cookies() {
		if k.Name == e.sm.CookieName() && k.Value != "" {
			var id uuid.UUID
			if err := e.h.pool.QueryRow(context.Background(), `SELECT id FROM session WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1`, e.h.tenant).Scan(&id); err != nil {
				e.t.Fatal(err)
			}
			return "", e.caller(func(r *http.Request) { r.AddCookie(k); r.Header.Set("X-CSRF-Token", e.sm.CSRFToken(id)) })
		}
	}
	back, _ := url.Parse(res.Header.Get("Location"))
	if back.Query().Get("error") == "" {
		e.t.Fatalf("no session and no reason: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	return back.Query().Get("error"), nil
}

func (e *scimEnv) in(who person) bool {
	return status(who, "GET", "/api/v1/findings", "") == http.StatusOK
}

// groupsOf are the groups of the open sessions of somebody.
func (e *scimEnv) groupsOf(email string) []string {
	e.t.Helper()
	var g []string
	if err := e.h.pool.QueryRow(context.Background(), `SELECT s.idp_groups FROM session s JOIN app_user a ON a.id = s.user_id WHERE s.tenant_id = $1 AND a.email = $2 ORDER BY s.created_at DESC LIMIT 1`, e.h.tenant, email).Scan(&g); err != nil {
		e.t.Fatal(err)
	}
	slices.Sort(g)
	return g
}

func total(v map[string]any) int { return int(v["totalResults"].(float64)) }

func q(filter string) string { return "?filter=" + url.QueryEscape(filter) }

// What Okta sends, in its order: look for the person, create them, change them with PUT, switch them off and on with a PATCH that has
// no path; push a group, give it another name, take somebody out.
func TestSCIM_AsOktaSendsIt(t *testing.T) {
	e := newSCIMEnv(t)
	find := "/Users" + q(`userName eq "ann@acme.io"`) + "&startIndex=1&count=100"
	if got := e.scim("GET", find, "", 200); total(got) != 0 || len(got["Resources"].([]any)) != 0 || got["schemas"].([]any)[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" {
		t.Fatalf("nobody yet: %v", got)
	}
	u := e.scim("POST", "/Users", `{`+scimUserURN+`,"userName":"ann@acme.io","name":{"givenName":"Ann","familyName":"Example"},"emails":[{"primary":true,"value":"ann@acme.io","type":"work"}],
		"displayName":"Ann Example","locale":"en-US","externalId":"00ujl29u0le5T6Aj10h7","groups":[],"password":"1mz050nq","active":true}`, 201)
	id := u["id"].(string)
	meta := u["meta"].(map[string]any)
	if meta["location"] != "https://rampart.test"+e.base+"/Users/"+id || meta["resourceType"] != "User" || u["externalId"] != "00ujl29u0le5T6Aj10h7" || u["active"] != true || u["name"].(map[string]any)["familyName"] != "Example" {
		t.Errorf("%v", u)
	}
	if n := e.h.count(`SELECT count(*) FROM scim_user WHERE tenant_id = $1 AND scim_user::text LIKE '%1mz050nq%'`, e.h.tenant); n != 0 || u["password"] != nil {
		t.Error("the password was kept or given back")
	}
	if got := e.scim("GET", find, "", 200); total(got) != 1 || got["Resources"].([]any)[0].(map[string]any)["id"] != id {
		t.Errorf("%v", got)
	}
	if got := e.scim("POST", "/Users", `{`+scimUserURN+`,"userName":"ANN@acme.io"}`, 409); got["scimType"] != "uniqueness" || got["status"] != "409" {
		t.Errorf("%v", got)
	}
	if got := e.scim("PUT", "/Users/"+id, `{`+scimUserURN+`,"id":"`+id+`","userName":"ann@acme.io","displayName":"Ann B","active":true}`, 200); got["displayName"] != "Ann B" || got["externalId"] != "00ujl29u0le5T6Aj10h7" {
		t.Errorf("%v", got)
	}
	off := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`
	if got := e.scim("PATCH", "/Users/"+id, off, 200); got["active"] != false {
		t.Errorf("%v", got)
	}
	if got := e.scim("GET", "/Users"+q(`active eq false`), "", 200); total(got) != 1 {
		t.Errorf("%v", got)
	}
	e.scim("PATCH", "/Users/"+id, strings.Replace(off, "false", "true", 1), 200)

	g := e.group("Helpers", id)
	e.scim("PATCH", "/Groups/"+g, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"id":"`+g+`","displayName":"Triage"}}]}`, 204)
	if got := e.scim("GET", "/Groups/"+g, "", 200); got["displayName"] != "Triage" || got["members"].([]any)[0].(map[string]any)["value"] != id {
		t.Errorf("%v", got)
	}
	e.scim("PATCH", "/Groups/"+g, `{"Operations":[{"op":"remove","path":"members[value eq \"`+id+`\"]"}]}`, 204)
	if got := e.scim("GET", "/Groups/"+g, "", 200); len(got["members"].([]any)) != 0 {
		t.Errorf("%v", got)
	}
	e.scim("DELETE", "/Groups/"+g, "", 204)
	e.scim("GET", "/Groups/"+g, "", 404)
}

// What Entra ID sends: other capitals, true and false as text, the group without its members, members taken out by value.
func TestSCIM_AsEntraSendsIt(t *testing.T) {
	e := newSCIMEnv(t)
	bob, eve := e.push("bob@acme.io", true), e.push("eve@acme.io", true)
	if got := e.scim("GET", "/Users"+q(`externalId eq "ext-bob@acme.io"`), "", 200); total(got) != 1 {
		t.Errorf("%v", got)
	}
	got := e.scim("PATCH", "/Users/"+bob, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"emails[type eq \"work\"].value","value":"robert@acme.io"},
		{"op":"Add","path":"name.familyName","value":"Example"},{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"R&D"},{"op":"Replace","path":"active","value":"False"}]}`, 200)
	if got["active"] != false || got["emails"].([]any)[0].(map[string]any)["value"] != "robert@acme.io" || got["name"].(map[string]any)["familyName"] != "Example" {
		t.Errorf("%v", got)
	}
	g := e.scim("POST", "/Groups", `{`+scimGroupURN+`,"externalId":"8aa1a0c0","displayName":"Ops"}`, 201)
	id := g["id"].(string)
	if got := e.scim("POST", "/Groups", `{`+scimGroupURN+`,"displayName":"ops"}`, 409); got["scimType"] != "uniqueness" {
		t.Errorf("%v", got)
	}
	members := func(op, a, b string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"` + op + `","path":"members","value":[{"$ref":null,"value":"` + a + `"},{"value":"` + b + `"}]}]}`
	}
	e.scim("PATCH", "/Groups/"+id, members("Add", bob, eve), 204)
	if got := e.scim("GET", "/Groups?excludedAttributes=members&filter="+url.QueryEscape(`displayName eq "Ops"`), "", 200); total(got) != 1 || got["Resources"].([]any)[0].(map[string]any)["members"] != nil {
		t.Errorf("%v", got)
	}
	if got := e.scim("GET", "/Groups/"+id+"?excludedAttributes=members", "", 200); got["members"] != nil || got["externalId"] != "8aa1a0c0" {
		t.Errorf("%v", got)
	}
	if got := e.scim("GET", "/Groups"+q(`id eq "`+id+`" and members eq "`+eve+`"`), "", 200); total(got) != 1 {
		t.Errorf("%v", got)
	}
	if got := e.scim("PATCH", "/Groups/"+id+"?attributes=members", members("Remove", bob, uuid.NewString()), 200); len(got["members"].([]any)) != 1 || got["displayName"] != nil || got["id"] != id {
		t.Errorf("%v", got)
	}
	if got := e.scim("PATCH", "/Groups/"+id, members("Add", bob, uuid.NewString()), 400); got["scimType"] != "invalidValue" {
		t.Errorf("a member nobody sent: %v", got)
	}
	if got := e.scim("GET", "/Groups/"+id, "", 200); len(got["members"].([]any)) != 1 {
		t.Errorf("a request that failed changed the group: %v", got)
	}
	e.scim("DELETE", "/Users/"+eve, "", 204)
	e.scim("GET", "/Users/"+eve, "", 404)
	e.scim("DELETE", "/Users/"+eve, "", 404)
	e.scim("PATCH", "/Users/"+eve, `{"Operations":[{"op":"replace","path":"active","value":true}]}`, 404)
	if got := e.scim("GET", "/Groups/"+id, "", 200); len(got["members"].([]any)) != 0 {
		t.Errorf("somebody deleted is still in the group: %v", got)
	}
	e.scim("PUT", "/Groups/"+id, members("Add", eve, eve), 400) // not a group
	if got := e.scim("GET", "/Users", "", 200); total(got) != 1 {
		t.Errorf("%v", got)
	}
}

// Switching somebody off ends what they have at once; switching them on lets them in again; deleting keeps them out.
func TestSCIM_SwitchedOffIsOut(t *testing.T) {
	e := newSCIMEnv(t)
	set := func(id string, on bool) {
		e.scim("PATCH", "/Users/"+id, fmt.Sprintf(`{"Operations":[{"op":"replace","path":"active","value":%v}]}`, on), 200)
	}
	id := e.push("ann@acme.io", true)
	code, ann := e.signIn("okta", "00u1", "ann@acme.io")
	if code != "" || !e.in(ann) {
		t.Fatalf("somebody the provider sent does not get in: %q", code)
	}
	if got := e.h.count(`SELECT count(*) FROM tenant_member m JOIN app_user a ON a.id = m.user_id WHERE m.tenant_id = $1 AND a.email = 'ann@acme.io' AND m.role = 'viewer'`, e.h.tenant); got != 1 {
		t.Error("they are not a viewer")
	}
	device := e.h.tokenFor(auth.RoleViewer, "ann@acme.io") // as the device login names it
	cli := e.caller(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+device) })
	_, other := e.signIn("okta", "00u2", "carl@acme.io")
	if other != nil {
		t.Fatal("somebody nobody sent got a role from nowhere")
	}
	bob := e.push("bob@acme.io", true)
	_, bobs := e.signIn("okta", "00u3", "bob@acme.io")

	// A token of a scan source belongs to the pipeline, whatever it is called.
	pipeline, source := e.h.tokenFor(auth.RoleViewer, "ann@acme.io"), uuid.New()
	if _, err := e.h.pool.Exec(context.Background(), `INSERT INTO scan_source (id, tenant_id, name, type, scanner_family) VALUES ($1, $2, 'ci', 'upload', 'semgrep')`, source, e.h.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.pool.Exec(context.Background(), `UPDATE api_token SET scan_source_id = $2 WHERE id = (SELECT id FROM api_token WHERE tenant_id = $1 AND name = 'ann@acme.io' ORDER BY created_at DESC, id DESC LIMIT 1)`, e.h.tenant, source); err != nil {
		t.Fatal(err)
	}
	ci := e.caller(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+pipeline) })
	left := func(table string) int {
		return e.h.count(`SELECT count(*) FROM `+table+` x JOIN app_user a ON a.id = x.user_id WHERE x.tenant_id = $1 AND a.email = 'ann@acme.io'`, e.h.tenant)
	}

	set(id, false)
	if e.in(ann) || e.in(cli) {
		t.Errorf("after it: session %v, token %v", e.in(ann), e.in(cli))
	}
	// Each on its own: a session that stayed would work again once they are back, and a membership would give an old role back.
	if s, m := left("session"), left("tenant_member"); s != 0 || m != 0 {
		t.Errorf("after it: %d sessions and %d memberships are left", s, m)
	}
	if !e.in(ci) {
		t.Error("the token of a scan source was revoked with the person")
	}
	if !e.in(bobs) {
		t.Error("somebody else was signed out")
	}
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io"); code != "deactivated" {
		t.Errorf("signing in again: %q", code)
	}
	if code, _ := e.signIn("okta", "00u1", "another@acme.io"); code != "deactivated" {
		t.Errorf("with another address: %q", code)
	}
	set(id, true)
	gone := ann
	code, ann = e.signIn("okta", "00u1", "ann@acme.io")
	if code != "" || !e.in(ann) {
		t.Errorf("switched on: %q", code)
	}
	if e.in(cli) || e.in(gone) {
		t.Error("what was taken away works again")
	}
	e.scim("DELETE", "/Users/"+id, "", 204)
	if e.h.count(`SELECT count(*) FROM scim_user WHERE tenant_id = $1 AND id = $2 AND active`, e.h.tenant, id) != 0 {
		t.Error("deleted, and still marked as active")
	}
	if e.in(ann) {
		t.Error("deleted, and still in")
	}
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io"); code != "deactivated" {
		t.Errorf("deleted: %q", code)
	}
	// Sent again, as after somebody comes back: they are a new user for the provider, and in.
	if again := e.push("ann@acme.io", true); again == id {
		t.Error("an id was used twice")
	}
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io"); code != "" {
		t.Errorf("sent again: %q", code)
	}
	_ = bob

	var actions []string
	rows, err := e.h.pool.Query(context.Background(), `SELECT action FROM audit_event WHERE tenant_id = $1 AND actor::text LIKE '%scim:okta%' AND resource_id = $2 ORDER BY at`, e.h.tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	if want := []string{"scim.user.create", "scim.user.deactivate", "scim.user.activate", "scim.user.delete"}; !slices.Equal(actions, want) {
		t.Errorf("the audit log says %v", actions)
	}
}

// Somebody who signed in before the provider was connected is the same person, and can be switched off.
func TestSCIM_SomebodyWhoWasHereBefore(t *testing.T) {
	e := newSCIMEnv(t)
	yes := auth.RoleViewer
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) { p.Spec.Provisioning.SCIM = nil })
	if code, _ := e.signIn("okta", "00u9", "old@acme.io"); code != "no_access" {
		t.Fatalf("%q", code) // the policy of this test gives nobody a role
	}
	id, err := e.h.store.UpsertUser(context.Background(), auth.User{Issuer: e.issuer, Subject: "00u9", Email: "Old@acme.io", Tenant: e.h.tenant})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.h.store.UpsertMember(context.Background(), e.h.tenant, id, yes); err != nil {
		t.Fatal(err)
	}
	_, old := e.signIn("okta", "00u9", "old@acme.io")
	if !e.in(old) {
		t.Fatal("a member does not get in")
	}
	e.provider(&e.h.tenant, e.idp, scimToken, nil)
	e.push("old@acme.io", false)
	if e.in(old) {
		t.Error("sent as switched off, and still in")
	}
	// Another provider's person with the same address is somebody else.
	e.provider(&e.h.tenant, "other", strings.Repeat("o", 40), func(p *domain.IdentityProvider) { p.Spec.OIDC.Issuer = "https://other.test" })
	who := e.person("mix@acme.io", "third")
	if code, _ := e.ask(strings.Repeat("o", 40), "POST", "/scim/v2/"+e.slug+"/other/Users", `{"userName":"mix@acme.io","active":false}`); code != 201 {
		t.Fatal(code)
	}
	if !e.in(who) {
		t.Error("a provider switched off a person of another one")
	}
}

// The groups a provider pushes give access through the bindings, also to whoever is signed in already.
func TestSCIM_GroupsGiveAccess(t *testing.T) {
	e := newSCIMEnv(t)
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) {
		p.Spec.Provisioning.GroupFilter, p.Spec.Provisioning.StripGroupPrefix = "^rp-", "rp-"
	})
	admin := e.token(auth.RoleAdmin, "root")
	e.give(admin, `{"subject":"helpers","subjectKind":"group","role":"triager",`+onApp(e.shop)+`}`, http.StatusCreated)

	ann := e.push("ann@acme.io", true)
	g := e.group("rp-helpers")
	// The sign-in claims the group, and another that is not pushed. What was pushed is what holds: Ann is not in it.
	code, who := e.signIn("okta", "00u1", "ann@acme.io", "rp-helpers", "rp-office", "hidden")
	if code != "" {
		t.Fatal(code)
	}
	if got := e.groupsOf("ann@acme.io"); !slices.Equal(got, []string{"office"}) || e.mayTriage(who, e.inShop) {
		t.Errorf("groups %v", got)
	}
	change := func(op string) {
		e.scim("PATCH", "/Groups/"+g, `{"Operations":[{"op":"`+op+`","path":"members","value":[{"value":"`+ann+`"}]}]}`, 204)
	}
	change("add")
	if got := e.groupsOf("ann@acme.io"); !slices.Equal(got, []string{"helpers", "office"}) || !e.mayTriage(who, e.inShop) || e.mayTriage(who, e.inWallet) {
		t.Errorf("put in the group while signed in: %v", got)
	}
	e.scim("PATCH", "/Groups/"+g, `{"Operations":[{"op":"replace","path":"displayName","value":"rp-others"}]}`, 204)
	if got := e.groupsOf("ann@acme.io"); !slices.Equal(got, []string{"office", "others"}) || e.mayTriage(who, e.inShop) {
		t.Errorf("the group has another name: %v", got)
	}
	e.scim("PATCH", "/Groups/"+g, `{"Operations":[{"op":"replace","path":"displayName","value":"rp-helpers"}]}`, 204)
	change("remove")
	if e.mayTriage(who, e.inShop) {
		t.Error("taken out of the group, and still a triager")
	}
	change("add")
	if code, again := e.signIn("okta", "00u1", "ann@acme.io"); code != "" || !e.mayTriage(again, e.inShop) {
		t.Errorf("a sign-in that claims nothing: %q", code)
	}
	e.scim("DELETE", "/Groups/"+g, "", 204)
	if e.mayTriage(who, e.inShop) {
		t.Error("the group is gone, and still gives a role")
	}
}

// jit: false together with scim: only those the provider sent.
func TestSCIM_OnlyWhoWasSent(t *testing.T) {
	e := newSCIMEnv(t)
	no := false
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) { p.Spec.Provisioning.JIT, p.Spec.Login.RequireGroup = &no, "staff" })
	id := e.push("ann@acme.io", true)
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io"); code != "group_required" {
		t.Errorf("without the group: %q", code)
	}
	e.group("staff", id)
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io"); code != "" {
		t.Errorf("sent, and in the group: %q", code)
	}
	// What the provider pushed about a group it pushes counts, not what the sign-in says of it.
	e.push("eve@acme.io", true)
	for _, says := range []string{"staff", "STAFF"} {
		if code, _ := e.signIn("okta", "00u7", "eve@acme.io", says); code != "group_required" {
			t.Errorf("the sign-in says %q, and the provider did not put them in it: %q", says, code)
		}
	}
	if code, _ := e.signIn("okta", "00u2", "bob@acme.io", "x"); code != "group_required" {
		t.Errorf("claims no group: %q", code)
	}
	if code, _ := e.signIn("okta", "00u2", "bob@acme.io", "staff"); code != "no_access" {
		t.Errorf("in the group, and not sent: %q", code)
	}
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) { p.Spec.Provisioning.JIT = &no })
	if code, _ := e.signIn("okta", "00u2", "bob@acme.io"); code != "no_access" {
		t.Errorf("not sent: %q", code)
	}
	// Without scim in the resource, what was sent stays and is not used.
	e.scim("PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) { p.Spec.Provisioning.SCIM = nil })
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io"); code == "deactivated" {
		t.Error("scim is off, and still decides")
	}
	if code, _ := e.ask(scimToken, "GET", e.base+"/Users", ""); code != 401 {
		t.Errorf("scim is off, and the address answers %d", code)
	}
}

// The change by the provider and the sign-in may cross: whoever was switched off in between has no session.
func TestSCIM_SwitchedOffDuringTheSignIn(t *testing.T) {
	e := newSCIMEnv(t)
	ctx := context.Background()
	id := uuid.MustParse(e.push("ann@acme.io", true))
	idp, err := e.h.store.GetIdentityProvider(ctx, &e.h.tenant, "okta")
	if err != nil {
		t.Fatal(err)
	}
	conn := auth.SCIMConnection(e.h.tenant, idp)
	user, _ := e.h.store.UpsertUser(ctx, auth.User{Issuer: e.issuer, Subject: "00u1", Email: "ann@acme.io", Tenant: e.h.tenant})
	_ = e.h.store.UpsertMember(ctx, e.h.tenant, user, auth.RoleViewer)
	e.scim("PATCH", "/Users/"+id.String(), `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	_ = e.h.store.UpsertMember(ctx, e.h.tenant, user, auth.RoleViewer)
	value, _, err := e.sm.CreateFederated(ctx, e.h.tenant, user, auth.IdPLink{ID: idp.ID, Name: "okta", Subject: "00u1"}, "", nil, auth.SessionLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if in, err := e.h.store.LinkSCIMUser(ctx, conn, id, user); in || err != nil {
		t.Fatalf("%v %v", in, err)
	}
	if e.in(e.caller(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: e.sm.CookieName(), Value: value}) })) {
		t.Error("the session of somebody switched off works")
	}
}

// Whose token it is decides what is seen: nothing of another provider, tenant or address, and the same answer to all of them.
func TestSCIM_WhoIsLetIn(t *testing.T) {
	e := newSCIMEnv(t)
	other := strings.Repeat("o", 40)
	e.provider(&e.h.tenant, "entra", other, nil)
	cluster := "corp-" + uuid.NewString()[:8]
	third := strings.Repeat("c", 40)
	e.provider(nil, cluster, third, func(p *domain.IdentityProvider) { p.Spec.AllowedTenants = []string{e.slug} })
	t.Cleanup(func() { _ = e.h.sys.DeleteIdentityProvider(context.Background(), nil, cluster) })
	e.provider(&e.h.tenant, "short", "short", nil)
	e.provider(&e.h.tenant, "none", "", nil)
	far := &domain.Tenant{ID: uuid.New(), Slug: "far-" + uuid.NewString()[:8], DisplayName: "far", CreatedAt: time.Now()}
	if err := e.h.sys.CreateTenant(context.Background(), far); err != nil {
		t.Fatal(err)
	}
	e.provider(&far.ID, "okta", strings.Repeat("f", 40), nil)

	id := e.push("ann@acme.io", true)
	path := func(tenant, idp string) string { return "/scim/v2/" + tenant + "/" + idp + "/Users" }
	var said string
	for name, c := range map[string][2]string{
		"no token":                          {"", e.base + "/Users"},
		"another token":                     {strings.Repeat("x", 32), e.base + "/Users"},
		"a part of the token":               {scimToken[:31], e.base + "/Users"},
		"the token of another provider":     {other, e.base + "/Users"},
		"a provider that is not there":      {scimToken, path(e.slug, "nobody")},
		"a tenant that is not there":        {scimToken, path("no-such-tenant", "okta")},
		"the same name in another tenant":   {scimToken, path(far.Slug, "okta")},
		"a token that is too short":         {"short", path(e.slug, "short")},
		"a provider whose token is missing": {"x", path(e.slug, "none")},
		"a cluster provider, not for them":  {third, path(far.Slug, cluster)},
		"discovery without a token":         {"", e.base + "/ServiceProviderConfig"},
	} {
		code, got := e.ask(c[0], "GET", c[1], "")
		text := fmt.Sprint(got)
		if said == "" {
			said = text
		}
		if code != 401 || text != said {
			t.Errorf("%s: %d %s", name, code, text)
		}
	}
	for idp, token := range map[string]string{"entra": other, cluster: third} {
		if code, got := e.ask(token, "GET", path(e.slug, idp), ""); code != 200 || total(got) != 0 {
			t.Errorf("%s sees %d %v", idp, code, got)
		}
		for _, m := range []string{"GET", "DELETE"} {
			if code, _ := e.ask(token, m, path(e.slug, idp)+"/"+id, ""); code != 404 {
				t.Errorf("%s: %s of another provider's user: %d", idp, m, code)
			}
		}
		if code, _ := e.ask(token, "POST", "/scim/v2/"+e.slug+"/"+idp+"/Groups", `{"displayName":"g","members":[{"value":"`+id+`"}]}`); code != 400 {
			t.Errorf("%s put another provider's user in a group: %d", idp, code)
		}
	}
	if code, _ := e.ask(third, "POST", path(e.slug, cluster), `{"userName":"ann@acme.io"}`); code != 201 {
		t.Errorf("the same name with another provider: %d", code)
	}
	// And the database itself keeps tenants apart (row-level security).
	conn := domain.SCIMConnection{TenantID: far.ID}
	if err := e.h.pool.QueryRow(context.Background(), `SELECT idp_id FROM scim_user WHERE id = $1`, id).Scan(&conn.IdPID); err != nil {
		t.Fatal(err)
	}
	if got, err := e.h.store.GetSCIMUser(context.Background(), conn, uuid.MustParse(id)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another tenant reads %+v, %v", got, err)
	}
	var n int
	tx, err := e.h.store.Pool().Begin(context.Background()) // the server's own role
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(context.Background(), `SELECT set_config('app.tenant_id', $1, true)`, far.ID.String()); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM scim_user) + (SELECT count(*) FROM scim_group) + (SELECT count(*) FROM scim_group_member)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("another tenant reads %d rows, %v", n, err)
	}
}

func TestSCIM_PagesFiltersAndRefusals(t *testing.T) {
	e := newSCIMEnv(t)
	var ids []string
	for i := range 5 {
		ids = append(ids, e.push(fmt.Sprintf("u%d@acme.io", i), i != 0))
	}
	page := func(query string) []string {
		got := e.scim("GET", "/Users?"+query, "", 200)
		if total(got) != 5 {
			t.Errorf("%s: %v of 5", query, got["totalResults"])
		}
		out := []string{}
		for _, r := range got["Resources"].([]any) {
			out = append(out, r.(map[string]any)["id"].(string))
		}
		if int(got["itemsPerPage"].(float64)) != len(out) {
			t.Errorf("%s: itemsPerPage %v", query, got["itemsPerPage"])
		}
		return out
	}
	for query, want := range map[string][]string{
		"": ids, "count=2": ids[:2], "startIndex=3&count=2": ids[2:4], "startIndex=5": ids[4:], "startIndex=6": {}, "count=0": {}, "count=-3": {}, "startIndex=0&count=1": ids[:1], "startIndex=-7&count=1": ids[:1], "count=999999": ids,
	} {
		if got := page(query); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", query, got, want)
		}
	}
	// A page has a largest size, whatever is asked for. A list of another provider, so that the counts here stay as they are.
	big := strings.Repeat("b", 40)
	e.provider(&e.h.tenant, "big", big, nil)
	if _, err := e.h.pool.Exec(context.Background(), `INSERT INTO scim_user (id, tenant_id, idp_id, user_name) SELECT gen_random_uuid(), $1, p.id, 'many' || n FROM identity_provider p, generate_series(1, 203) n WHERE p.tenant_id = $1 AND p.name = 'big'`, e.h.tenant); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{"": 100, "?count=1000": 200, "?count=1000&startIndex=201": 3} {
		if code, got := e.ask(big, "GET", "/scim/v2/"+e.slug+"/big/Users"+query, ""); code != 200 || total(got) != 203 || len(got["Resources"].([]any)) != want {
			t.Errorf("%q: %d, %v in all, want %d on the page", query, code, got["totalResults"], want)
		}
	}
	for filter, want := range map[string]int{
		`userName eq "U1@ACME.io"`: 1, `emails[type eq "WORK" and value eq "u2@acme.io"]`: 1, `emails[type eq "home" and value eq "u2@acme.io"]`: 0, `emails.value eq "u2@acme.io" and active eq true`: 1,
		`active eq true`: 4, `id eq "` + strings.ToUpper(ids[0]) + `"`: 1, `id eq "not-an-id"`: 0, `externalId eq "EXT-u1@acme.io"`: 0, `userName eq "u%"`: 0, `userName eq "' OR 1=1 --"`: 0,
	} {
		if got := e.scim("GET", "/Users"+q(filter), "", 200); total(got) != want {
			t.Errorf("%s: %v, want %d", filter, got["totalResults"], want)
		}
	}
	if got := e.scim("GET", "/Users/"+ids[0]+"?attributes=userName,urn:ietf:params:scim:schemas:core:2.0:User:active", "", 200); len(got) != 4 || got["active"] != false {
		t.Errorf("attributes: %v", got)
	}
	for _, c := range []struct {
		method, path, body string
		status             int
		kind               any
	}{
		{"GET", "/Users" + q(`userName co "a"`), "", 400, "invalidFilter"}, {"GET", "/Groups" + q(`userName eq "a"`), "", 400, "invalidFilter"}, {"GET", "/Users?count=ten", "", 400, "invalidValue"},
		{"POST", "/Users", `{"userName":`, 400, "invalidSyntax"}, {"POST", "/Users", `[]`, 400, "invalidSyntax"}, {"POST", "/Users", `{"userName":"a"} {}`, 400, "invalidSyntax"}, {"POST", "/Users", ``, 400, "invalidSyntax"}, {"POST", "/Users", `{}`, 400, "invalidValue"},
		{"POST", "/Users", `{"userName":"` + strings.Repeat("a", 5<<20) + `"}`, 413, nil},
		{"PATCH", "/Users/" + ids[0], `{"Operations":[{"op":"replace","path":"userName","value":"u1@acme.io"}]}`, 409, "uniqueness"},
		{"PATCH", "/Users/" + ids[0], `{"Operations":[{"op":"replace","path":"displayName","value":"X"},{"op":"remove","path":"userName"}]}`, 400, "mutability"},
		{"GET", "/Users/1", "", 404, nil}, {"GET", "/Devices", "", 404, nil}, {"DELETE", "/Users", "", 405, nil}, {"POST", "/Users/" + ids[0], `{}`, 405, nil},
		{"GET", "/Me", "", 501, nil}, {"POST", "/Bulk", `{}`, 501, nil}, {"POST", "/Users/.search", `{}`, 501, nil},
		{"GET", "/Schemas" + q(`id eq "x"`), "", 403, nil}, {"GET", "/Schemas/nothing", "", 404, nil}, {"POST", "/Schemas", `{}`, 405, nil},
	} {
		got := e.scim(c.method, c.path, c.body, c.status)
		if got["scimType"] != c.kind || got["status"] != fmt.Sprint(c.status) || got["schemas"].([]any)[0] != "urn:ietf:params:scim:api:messages:2.0:Error" {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
	before := e.scim("GET", "/Users/"+ids[0], "", 200)
	if before["displayName"] != nil {
		t.Error("a request that failed changed the user")
	}
	after := e.scim("PATCH", "/Users/"+ids[0], `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
	if fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("nothing changed, and yet: %v, was %v", after, before)
	}
	if n := e.h.count(`SELECT count(*) FROM audit_event WHERE tenant_id = $1 AND resource_id = $2`, e.h.tenant, ids[0]); n != 1 {
		t.Errorf("%d lines in the audit log for one change", n)
	}
	for path, want := range map[string]int{"/ResourceTypes": 2, "/Schemas": 2} {
		got := e.scim("GET", path, "", 200)
		if total(got) != want {
			t.Errorf("%s: %v", path, got)
		}
		for _, r := range got["Resources"].([]any) {
			id := r.(map[string]any)["id"].(string)
			if one := e.scim("GET", path+"/"+id, "", 200); one["id"] != id {
				t.Errorf("%s/%s: %v", path, id, one)
			}
		}
	}
	if got := e.scim("GET", "/ServiceProviderConfig", "", 200); got["patch"].(map[string]any)["supported"] != true || got["bulk"].(map[string]any)["supported"] != false || got["filter"].(map[string]any)["maxResults"] != 200.0 {
		t.Errorf("%v", got)
	}
}
