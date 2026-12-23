package auth_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/secrets"
)

const samlSLO = samlPublicURL + "/auth/saml/corp/slo?tenant=default"

// fedSAML is a Rampart with one tenant's SAML provider, "corp", that has a Single Logout service (D199).
type fedSAML struct {
	*samlEnv
	sp   samlKey // the service provider's key pair, when the provider has one
	logs *bytes.Buffer
}

type fedSAMLOpts struct {
	noKeyPair bool
	noRevoker bool
	sloPost   bool // the IdP offers its logout service by HTTP-POST only
	noSLO     bool // the IdP offers none
}

func newFedSAML(t *testing.T, o fedSAMLOpts) *fedSAML {
	t.Helper()
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant := domain.NewID()
	_ = st.CreateTenant(ctx, &domain.Tenant{ID: tenant, Slug: "default", DisplayName: "Default"})
	idpKey, sp := newSAMLKey(t), newSAMLKey(t)
	md := idpKey.metadata()
	if !o.noSLO {
		binding := "HTTP-Redirect"
		if o.sloPost {
			binding = "HTTP-POST"
		}
		md = strings.Replace(md, "<md:SingleSignOnService",
			`<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:`+binding+`" Location="https://idp.test/slo"/><md:SingleSignOnService`, 1)
	}
	prov := domain.IdentityProvider{
		ID: domain.NewID(), TenantID: &tenant, Name: "corp", DisplayName: "Corp", Type: domain.IdPSAML,
		Spec: domain.IdentityProviderSpec{Type: domain.IdPSAML, SAML: &domain.IdPSAMLConfig{MetadataXML: md}},
	}
	cipher, err := secrets.NewCipher(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if !o.noKeyPair {
		kder, err := x509.MarshalPKCS8PrivateKey(sp.key)
		if err != nil {
			t.Fatal(err)
		}
		plain, _ := json.Marshal(domain.IdPSecrets{
			SPCertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sp.cert})),
			SPKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})),
		})
		if prov.SealedSecrets, err = cipher.Encrypt(tenant, domain.IdPSecretsName("corp"), plain); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveIdentityProvider(ctx, &tenant, prov); err != nil {
		t.Fatal(err)
	}
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32)), Secure: true})
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	authn.SetSessions(sm)
	logs := &bytes.Buffer{}
	deps := auth.HandlerDeps{
		Sessions: sm, Identity: st, Tenants: st, IdPs: st, Authn: authn,
		Policy:    auth.RolePolicy{DefaultRole: auth.RoleViewer},
		PublicURL: samlPublicURL, SAMLReplay: &memReplay{}, OpenIdPSecrets: cipher.Decrypt,
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
	}
	if !o.noRevoker {
		deps.Revoker = st
	}
	mux := http.NewServeMux()
	auth.NewHandlers(deps).RegisterRoutes(mux)
	return &fedSAML{samlEnv: &samlEnv{h: mux, idpKey: idpKey}, sp: sp, logs: logs}
}

func (e *fedSAML) signIn(t *testing.T, nameID string) *http.Cookie {
	t.Helper()
	reqID, relay, cookies := e.start(t)
	loc, c := e.post(buildSAMLResponse(t, e.idpKey, samlResponseOpts{requestID: reqID, signAssertion: true, nameID: nameID}), relay, cookies)
	if c == nil {
		t.Fatalf("no session: %s\n%s", loc, e.logs.String())
	}
	return c
}

func (e *fedSAML) serve(req *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *fedSAML) alive(c *http.Cookie) bool {
	return e.serve(httptest.NewRequest("GET", "/auth/session", nil), c).Code == http.StatusOK
}

func (e *fedSAML) logout(t *testing.T, c *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.Unmarshal(e.serve(httptest.NewRequest("GET", "/auth/session", nil), c).Body.Bytes(), &body)
	req := httptest.NewRequest("POST", "/auth/logout", nil)
	req.Header.Set("X-CSRF-Token", body.CSRFToken)
	return e.serve(req, c)
}

// slo posts one SAML message (field SAMLRequest or SAMLResponse) to the logout address.
func (e *fedSAML) slo(field, msg, relay, query string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	form := url.Values{field: {msg}, "RelayState": {relay}}
	req := httptest.NewRequest("POST", "/auth/saml/corp/slo"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return e.serve(req, cookies...)
}

type logoutMsg struct {
	id, nameID, index, destination, inResponseTo, issuer string
	issued                                               time.Time
	signer                                               *samlKey
	unsigned                                             bool
}

func (e *fedSAML) sealMsg(t *testing.T, root, inner string, m logoutMsg) string {
	t.Helper()
	if m.id == "" {
		m.id = "_l" + strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	if m.destination == "" {
		m.destination = samlSLO
	}
	if m.issuer == "" {
		m.issuer = samlIdPEntity
	}
	if m.issued.IsZero() {
		m.issued = time.Now()
	}
	irt := ""
	if m.inResponseTo != "" {
		irt = ` InResponseTo="` + m.inResponseTo + `"`
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<samlp:` + root + ` xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + m.id +
		`" Version="2.0" IssueInstant="` + m.issued.UTC().Format("2006-01-02T15:04:05Z") + `" Destination="` + m.destination + `"` + irt + `><saml:Issuer>` + m.issuer +
		`</saml:Issuer>` + inner + `</samlp:` + root + `>`); err != nil {
		t.Fatal(err)
	}
	el := doc.Root()
	if !m.unsigned {
		k := e.idpKey
		if m.signer != nil {
			k = *m.signer
		}
		el = k.sign(t, el, "")
	}
	out := etree.NewDocument()
	out.SetRoot(el)
	b, err := out.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (e *fedSAML) logoutRequest(t *testing.T, m logoutMsg) string {
	inner := `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">` + m.nameID + `</saml:NameID>`
	if m.index != "" {
		inner += `<samlp:SessionIndex>` + m.index + `</samlp:SessionIndex>`
	}
	return e.sealMsg(t, "LogoutRequest", inner, m)
}

func (e *fedSAML) logoutResponse(t *testing.T, m logoutMsg) string {
	return e.sealMsg(t, "LogoutResponse", `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>`, m)
}

// inflate decodes an HTTP-Redirect binding message.
func inflate(t *testing.T, v string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// redirectSigned checks the query signature of the HTTP-Redirect binding (saml-bindings 3.4.4.1) with the SP's key.
func (e *fedSAML) redirectSigned(u *url.URL) bool {
	part := map[string]string{}
	for _, kv := range strings.Split(u.RawQuery, "&") {
		k, _, _ := strings.Cut(kv, "=")
		part[k] = kv
	}
	msg := part["SAMLRequest"]
	if msg == "" {
		msg = part["SAMLResponse"]
	}
	signed := msg
	if part["RelayState"] != "" {
		signed += "&" + part["RelayState"]
	}
	signed += "&" + part["SigAlg"]
	sig, err := base64.StdEncoding.DecodeString(u.Query().Get("Signature"))
	if err != nil || len(sig) == 0 || u.Query().Get("SigAlg") != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" {
		return false
	}
	sum := sha256.Sum256([]byte(signed))
	return rsa.VerifyPKCS1v15(&e.sp.key.PublicKey, crypto.SHA256, sum[:], sig) == nil
}

func TestSAMLKeyPairIsPublishedAndSignsRequests(t *testing.T) {
	e := newFedSAML(t, fedSAMLOpts{})
	md := e.serve(httptest.NewRequest("GET", "/auth/saml/corp/metadata?tenant=default", nil)).Body.String()
	for _, want := range []string{`use="signing"`, `use="encryption"`, base64.StdEncoding.EncodeToString(e.sp.cert), `Location="` + samlSLO + `"`} {
		if !strings.Contains(md, want) {
			t.Errorf("the metadata lacks %q", want)
		}
	}
	if strings.Contains(md, "PRIVATE") || strings.Contains(md, base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(e.sp.key))[:60]) {
		t.Error("the metadata holds the private key")
	}
	u, _ := url.Parse(e.serve(httptest.NewRequest("GET", "/auth/login?idp=corp&tenant=default", nil)).Header().Get("Location"))
	if !e.redirectSigned(u) {
		t.Errorf("the AuthnRequest is not signed with the key pair: %s", u)
	}

	plain := newFedSAML(t, fedSAMLOpts{noKeyPair: true})
	md = plain.serve(httptest.NewRequest("GET", "/auth/saml/corp/metadata?tenant=default", nil)).Body.String()
	if strings.Contains(md, "KeyDescriptor") {
		t.Error("a key is published without a key pair")
	}
	u, _ = url.Parse(plain.serve(httptest.NewRequest("GET", "/auth/login?idp=corp&tenant=default", nil)).Header().Get("Location"))
	if u.Query().Get("Signature") != "" {
		t.Error("a signature without a key pair")
	}
}

// encryptAssertion replaces the Response's assertion with one encrypted to key.
func encryptAssertion(t *testing.T, response string, key samlKey) string {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(response)
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	a := doc.Root().SelectElement("Assertion")
	if a == nil {
		t.Fatal("no assertion")
	}
	ad := etree.NewDocument()
	ad.SetRoot(a.Copy())
	plain, err := ad.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(key.cert)
	if err != nil {
		t.Fatal(err)
	}
	enc := xmlenc.OAEP()
	enc.BlockCipher = xmlenc.AES256GCM
	data, err := enc.Encrypt(cert, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc.Root().RemoveChild(a)
	doc.Root().CreateElement("saml:EncryptedAssertion").AddChild(data)
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

func TestSAMLEncryptedAssertion(t *testing.T) {
	cases := []struct {
		name      string
		opts      fedSAMLOpts
		otherKey  bool
		unsigned  bool
		wantLogin bool
	}{
		{name: "to our key", wantLogin: true},
		{name: "to another key", otherKey: true},
		{name: "without a key pair", opts: fedSAMLOpts{noKeyPair: true}},
		{name: "encrypted but not signed: anyone can encrypt to a public key", unsigned: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newFedSAML(t, c.opts)
			to := e.sp
			if c.otherKey {
				to = newSAMLKey(t)
			}
			reqID, relay, cookies := e.start(t)
			resp := encryptAssertion(t, buildSAMLResponse(t, e.idpKey, samlResponseOpts{requestID: reqID, signAssertion: !c.unsigned}), to)
			loc, sess := e.post(resp, relay, cookies)
			if (sess != nil) != c.wantLogin {
				t.Errorf("signed in = %v, want %v (%s)\n%s", sess != nil, c.wantLogin, loc, e.logs.String())
			}
		})
	}
}

func TestSAMLLogoutSendsASignedRequestAndTakesTheAnswer(t *testing.T) {
	e := newFedSAML(t, fedSAMLOpts{})
	c := e.signIn(t, "alice@example.com")
	rec := e.logout(t, c)
	var out struct {
		RedirectTo string `json:"redirectTo"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	u, err := url.Parse(out.RedirectTo)
	if rec.Code != http.StatusOK || err != nil || u.Host != "idp.test" || u.Path != "/slo" {
		t.Fatalf("logout: %d %s\n%s", rec.Code, rec.Body.String(), e.logs.String())
	}
	if e.alive(c) {
		t.Error("the session survived the logout")
	}
	if !e.redirectSigned(u) {
		t.Error("the LogoutRequest is not signed with the key pair")
	}
	req := inflate(t, u.Query().Get("SAMLRequest"))
	for _, want := range []string{"LogoutRequest", ">alice@example.com<", ">s1<", `Destination="https://idp.test/slo"`} {
		if !strings.Contains(req, want) {
			t.Errorf("the LogoutRequest lacks %q: %s", want, req)
		}
	}
	id := samlReqIDRe.FindStringSubmatch(req)[1]
	relay := u.Query().Get("RelayState")
	var state []*http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if strings.HasSuffix(ck.Name, "_slo") {
			if ck.Path != "/auth/saml/" || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteNoneMode {
				t.Errorf("logout state cookie: %+v", ck)
			}
			state = append(state, ck)
		}
	}
	if len(state) != 1 {
		t.Fatalf("logout state cookies: %d", len(state))
	}

	// Every answer sends the browser home; the log says which ones were accepted.
	forger := newSAMLKey(t)
	cases := []struct {
		name    string
		msg     logoutMsg
		relay   string
		cookies []*http.Cookie
		log     string // "" when the answer is accepted
	}{
		{name: "the answer", msg: logoutMsg{inResponseTo: id}, relay: relay, cookies: state},
		{name: "unsigned", msg: logoutMsg{inResponseTo: id, unsigned: true}, relay: relay, cookies: state, log: "logout response refused"},
		{name: "signed by another key", msg: logoutMsg{inResponseTo: id, signer: &forger}, relay: relay, cookies: state, log: "logout response refused"},
		{name: "to another request", msg: logoutMsg{inResponseTo: "id-other"}, relay: relay, cookies: state, log: "logout response refused"},
		{name: "wrong relay state", msg: logoutMsg{inResponseTo: id}, relay: "x", cookies: state, log: "without the logout it answers"},
		{name: "no state cookie", msg: logoutMsg{inResponseTo: id}, relay: relay, log: "without the logout it answers"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.logs.Reset()
			rec := e.slo("SAMLResponse", e.logoutResponse(t, c.msg), c.relay, "?tenant=default", c.cookies...)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != samlPublicURL+"/" {
				t.Errorf("%d -> %q", rec.Code, rec.Header().Get("Location"))
			}
			if c.log == "" && e.logs.Len() != 0 || !strings.Contains(e.logs.String(), c.log) {
				t.Errorf("log: %q, want %q", e.logs.String(), c.log)
			}
		})
	}
}

func TestSAMLLogoutStaysLocal(t *testing.T) {
	for name, o := range map[string]fedSAMLOpts{
		"no key pair": {noKeyPair: true}, "no logout service": {noSLO: true}, "logout service by POST only": {sloPost: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newFedSAML(t, o)
			c := e.signIn(t, "")
			if rec := e.logout(t, c); rec.Code != http.StatusNoContent {
				t.Errorf("logout: %d %s", rec.Code, rec.Body.String())
			}
			if e.alive(c) {
				t.Error("the session survived")
			}
		})
	}
}

func TestSAMLIdPInitiatedLogout(t *testing.T) {
	e := newFedSAML(t, fedSAMLOpts{})
	alice, bob := e.signIn(t, "alice@example.com"), e.signIn(t, "bob@example.com")

	// Another SessionIndex: a valid request that names no session here.
	if rec := e.slo("SAMLRequest", e.logoutRequest(t, logoutMsg{nameID: "alice@example.com", index: "s2"}), "", "?tenant=default"); rec.Code != http.StatusFound || !e.alive(alice) {
		t.Errorf("another SessionIndex: %d, alive %v", rec.Code, e.alive(alice))
	}

	msg := e.logoutRequest(t, logoutMsg{id: "_lr1", nameID: "alice@example.com", index: "s1"})
	rec := e.slo("SAMLRequest", msg, "rs1", "?tenant=default", alice)
	u, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || u.Host != "idp.test" || u.Path != "/slo" || u.Query().Get("RelayState") != "rs1" {
		t.Fatalf("answer: %d %s\n%s", rec.Code, u, e.logs.String())
	}
	if !e.redirectSigned(u) {
		t.Error("the LogoutResponse is not signed")
	}
	resp := inflate(t, u.Query().Get("SAMLResponse"))
	if !strings.Contains(resp, `InResponseTo="_lr1"`) || !strings.Contains(resp, "status:Success") {
		t.Errorf("LogoutResponse: %s", resp)
	}
	if e.alive(alice) || !e.alive(bob) {
		t.Errorf("alice alive %v (want false), bob alive %v (want true)", e.alive(alice), e.alive(bob))
	}
	cleared := false
	for _, ck := range rec.Result().Cookies() {
		cleared = cleared || strings.HasSuffix(ck.Name, "rampart_session") && ck.MaxAge < 0
	}
	if !cleared {
		t.Error("the browser keeps the ended session's cookie")
	}

	// The same request again is a replay, even for a new session of the same person.
	again := e.signIn(t, "alice@example.com")
	if rec := e.slo("SAMLRequest", msg, "", "?tenant=default"); rec.Code != http.StatusBadRequest || !e.alive(again) {
		t.Errorf("replay: %d, alive %v", rec.Code, e.alive(again))
	}
	// Without a SessionIndex every session of the person ends; another person's browser keeps its cookie.
	rec = e.slo("SAMLRequest", e.logoutRequest(t, logoutMsg{nameID: "alice@example.com"}), "", "?tenant=default", bob)
	if rec.Code != http.StatusFound || e.alive(again) || !e.alive(bob) || len(rec.Result().Cookies()) != 0 {
		t.Errorf("no SessionIndex: %d, alice alive %v, bob alive %v, cookies %v", rec.Code, e.alive(again), e.alive(bob), rec.Result().Cookies())
	}
}

func TestSAMLIdPInitiatedLogoutRefusals(t *testing.T) {
	forger := newSAMLKey(t)
	who := "alice@example.com"
	cases := []struct {
		name  string
		msg   logoutMsg
		query string
	}{
		{name: "unsigned", msg: logoutMsg{nameID: who, unsigned: true}},
		{name: "signed by another key", msg: logoutMsg{nameID: who, signer: &forger}},
		{name: "another issuer", msg: logoutMsg{nameID: who, issuer: "https://evil.test"}},
		{name: "another destination", msg: logoutMsg{nameID: who, destination: samlPublicURL + "/auth/saml/corp/slo"}},
		{name: "an hour old", msg: logoutMsg{nameID: who, issued: time.Now().Add(-time.Hour)}},
		{name: "no name", msg: logoutMsg{nameID: ""}},
		{name: "a blank name with a SessionIndex, which would end whoever holds it", msg: logoutMsg{nameID: " ", index: "s1"}},
		{name: "unknown tenant", msg: logoutMsg{nameID: who}, query: "?tenant=nope"},
		{name: "no tenant", msg: logoutMsg{nameID: who}, query: "?x=1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newFedSAML(t, fedSAMLOpts{})
			sess := e.signIn(t, who)
			q := c.query
			if q == "" {
				q = "?tenant=default"
			}
			if rec := e.slo("SAMLRequest", e.logoutRequest(t, c.msg), "", q); rec.Code != http.StatusBadRequest {
				t.Errorf("want 400, got %d %s", rec.Code, rec.Header().Get("Location"))
			}
			if !e.alive(sess) {
				t.Error("a refused request ended the session")
			}
		})
	}
	t.Run("no message", func(t *testing.T) {
		e := newFedSAML(t, fedSAMLOpts{})
		if rec := e.serve(httptest.NewRequest("GET", "/auth/saml/corp/slo?tenant=default", nil)); rec.Code != http.StatusBadRequest {
			t.Errorf("%d", rec.Code)
		}
	})
}

func TestSAMLIdPInitiatedLogoutSaysWhenItFailed(t *testing.T) {
	e := newFedSAML(t, fedSAMLOpts{noRevoker: true})
	c := e.signIn(t, "")
	rec := e.slo("SAMLRequest", e.logoutRequest(t, logoutMsg{nameID: "alice@example.com"}), "", "?tenant=default")
	u, _ := url.Parse(rec.Header().Get("Location"))
	if resp := inflate(t, u.Query().Get("SAMLResponse")); !strings.Contains(resp, "status:Responder") || strings.Contains(resp, "status:Success") {
		t.Errorf("sessions that could not be ended must not be reported as ended: %s", resp)
	}
	if !e.alive(c) {
		t.Error("the session ended")
	}
}

func TestSAMLIdPInitiatedLogoutAnswersByPOST(t *testing.T) {
	e := newFedSAML(t, fedSAMLOpts{sloPost: true})
	c := e.signIn(t, "")
	rec := e.slo("SAMLRequest", e.logoutRequest(t, logoutMsg{nameID: "alice@example.com"}), `"><script>x</script>`, "?tenant=default")
	body, csp := rec.Body.String(), rec.Header().Get("Content-Security-Policy")
	if rec.Code != http.StatusOK || !strings.Contains(body, `action="https://idp.test/slo"`) || !strings.Contains(body, `name="SAMLResponse"`) {
		t.Fatalf("%d %s", rec.Code, body)
	}
	if strings.Contains(body, "<script>x") {
		t.Error("the relay state is not escaped")
	}
	_, nonce, _ := strings.Cut(csp, "'nonce-")
	nonce, _, _ = strings.Cut(nonce, "'")
	if nonce == "" || !strings.Contains(body, `nonce="`+nonce+`"`) || !strings.Contains(csp, "form-action https://idp.test") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP %q", csp)
	}
	if e.alive(c) {
		t.Error("the session survived")
	}
}
