package auth_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

const (
	samlPublicURL = "https://rampart.test"
	samlIdPEntity = "https://idp.test/entity"
	samlACS       = samlPublicURL + "/auth/saml/corp/acs"
	samlAudience  = samlPublicURL + "/auth/saml/corp/metadata"
)

// samlKey is a signing identity of a test IdP.
type samlKey struct {
	key  *rsa.PrivateKey
	cert []byte // DER
}

func newSAMLKey(t testing.TB) samlKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "idp.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return samlKey{key: key, cert: der}
}

func (k samlKey) metadata() string {
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + samlIdPEntity + `">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(k.cert) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`
}

// sign signs el enveloped, with RSA-SHA256 unless method says otherwise.
func (k samlKey) sign(t testing.TB, el *etree.Element, method string) *etree.Element {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{k.cert}, PrivateKey: k.key}))
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if method == "" {
		method = dsig.RSASHA256SignatureMethod
	}
	if err := ctx.SetSignatureMethod(method); err != nil {
		t.Fatal(err)
	}
	if method == dsig.RSASHA1SignatureMethod {
		ctx.Hash = 3 // crypto.SHA1: digest SHA-1 as well
	}
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// samlResponseOpts shapes one test Response.
type samlResponseOpts struct {
	requestID      string
	audience       string
	notOnOrAfter   time.Time
	signAssertion  bool
	signResponse   bool
	signer         *samlKey // default: the IdP's key
	sigMethod      string
	tamperNameID   string // replaces the NameID after signing
	nameID, email  string
	groups         []string
	assertionIDSet string
}

func buildSAMLResponse(t testing.TB, idpKey samlKey, o samlResponseOpts) string {
	t.Helper()
	now := time.Now().UTC()
	ts := func(x time.Time) string { return x.UTC().Format("2006-01-02T15:04:05Z") }
	if o.audience == "" {
		o.audience = samlAudience
	}
	if o.notOnOrAfter.IsZero() {
		o.notOnOrAfter = now.Add(5 * time.Minute)
	}
	if o.nameID == "" {
		o.nameID = "alice@example.com"
	}
	signer := idpKey
	if o.signer != nil {
		signer = *o.signer
	}
	aID := o.assertionIDSet
	if aID == "" {
		aID = "_a" + strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	attrs := ""
	if o.email != "" {
		attrs += `<saml:Attribute Name="email"><saml:AttributeValue>` + o.email + `</saml:AttributeValue></saml:Attribute>`
	}
	attrs += `<saml:Attribute Name="displayName"><saml:AttributeValue>Alice</saml:AttributeValue></saml:Attribute>`
	if len(o.groups) > 0 {
		attrs += `<saml:Attribute Name="groups">`
		for _, g := range o.groups {
			attrs += `<saml:AttributeValue>` + g + `</saml:AttributeValue>`
		}
		attrs += `</saml:Attribute>`
	}
	assertionXML := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + aID + `" Version="2.0" IssueInstant="` + ts(now) + `">` +
		`<saml:Issuer>` + samlIdPEntity + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">` + o.nameID + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="` + o.requestID +
		`" NotOnOrAfter="` + ts(o.notOnOrAfter) + `" Recipient="` + samlACS + `"/></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="` + ts(now.Add(-time.Minute)) + `" NotOnOrAfter="` + ts(o.notOnOrAfter) + `"><saml:AudienceRestriction><saml:Audience>` +
		o.audience + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="` + ts(now) + `" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
		`<saml:AttributeStatement>` + attrs + `</saml:AttributeStatement></saml:Assertion>`
	adoc := etree.NewDocument()
	if err := adoc.ReadFromString(assertionXML); err != nil {
		t.Fatal(err)
	}
	assertionEl := adoc.Root()
	if o.signAssertion {
		assertionEl = signer.sign(t, assertionEl, o.sigMethod)
	}
	resp := etree.NewElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	resp.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	resp.CreateAttr("ID", "_r"+strings.ReplaceAll(uuid.NewString(), "-", ""))
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", ts(now))
	resp.CreateAttr("Destination", samlACS)
	resp.CreateAttr("InResponseTo", o.requestID)
	iss := resp.CreateElement("saml:Issuer")
	iss.SetText(samlIdPEntity)
	status := resp.CreateElement("samlp:Status")
	status.CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")
	resp.AddChild(assertionEl)
	if o.signResponse {
		resp = signer.sign(t, resp, o.sigMethod)
	}
	doc := etree.NewDocument()
	doc.SetRoot(resp)
	out, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	if o.tamperNameID != "" {
		out = strings.Replace(out, ">"+o.nameID+"</saml:NameID>", ">"+o.tamperNameID+"</saml:NameID>", 1)
	}
	return base64.StdEncoding.EncodeToString([]byte(out))
}

// memReplay is an in-memory SAMLReplayStore.
type memReplay struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (m *memReplay) ConsumeSAMLAssertion(_ context.Context, key string, until time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	if exp, ok := m.seen[key]; ok && time.Now().Before(exp) {
		return false, nil
	}
	m.seen[key] = until
	return true, nil
}

type samlEnv struct {
	h      http.Handler
	idpKey samlKey
}

func newSAMLEnv(t testing.TB) *samlEnv { return newSAMLEnvWith(t, nil) }

func newSAMLEnvWith(t testing.TB, change func(*domain.IdentityProvider)) *samlEnv {
	t.Helper()
	st := ingest.NewMemoryStore()
	tenant := domain.NewID()
	ctx := context.Background()
	_ = st.CreateTenant(ctx, &domain.Tenant{ID: tenant, Slug: "default", DisplayName: "Default"})
	k := newSAMLKey(t)
	idp := domain.IdentityProvider{
		ID: domain.NewID(), TenantID: &tenant, Name: "corp", DisplayName: "Corp", Type: domain.IdPSAML,
		Spec: domain.IdentityProviderSpec{Type: domain.IdPSAML, SAML: &domain.IdPSAMLConfig{MetadataXML: k.metadata()}},
	}
	if change != nil {
		change(&idp)
	}
	if err := st.SaveIdentityProvider(ctx, &tenant, idp); err != nil {
		t.Fatal(err)
	}
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32)), Secure: true})
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	authn.SetSessions(sm)
	h := auth.NewHandlers(auth.HandlerDeps{
		Sessions: sm, Identity: st, Tenants: st, IdPs: st, Authn: authn,
		Policy:    auth.RolePolicy{DefaultRole: auth.RoleViewer, Bindings: []auth.Binding{{Kind: "group", Name: "devs", Role: auth.RoleTriager}}},
		PublicURL: samlPublicURL, SAMLReplay: &memReplay{},
	})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return &samlEnv{h: mux, idpKey: k}
}

var samlReqIDRe = regexp.MustCompile(`ID="([^"]+)"`)

// start runs /auth/login for the SAML IdP and returns the AuthnRequest id, the RelayState and the cookies set.
func (e *samlEnv) start(t testing.TB) (reqID, relay string, cookies []*http.Cookie) {
	t.Helper()
	return e.startIn(t, "default")
}

// startIn is start for the IdP of another tenant.
func (e *samlEnv) startIn(t testing.TB, tenant string) (reqID, relay string, cookies []*http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/auth/login?idp=corp&tenant="+tenant+"&return_to=/t/default/findings", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc.Host != "idp.test" || loc.Path != "/sso" {
		t.Fatalf("login must redirect to the IdP's SSO endpoint: %s", loc)
	}
	raw, err := base64.StdEncoding.DecodeString(loc.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	xmlReq, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	m := samlReqIDRe.FindSubmatch(xmlReq)
	if m == nil {
		t.Fatalf("no ID in AuthnRequest: %s", xmlReq)
	}
	for _, c := range rec.Result().Cookies() {
		if strings.HasSuffix(c.Name, "_saml") {
			if c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly || c.Path != "/auth/saml/" {
				t.Errorf("SAML state cookie must be HttpOnly, Secure, SameSite=None, Path=/auth/saml/: %+v", c)
			}
		}
	}
	return string(m[1]), loc.Query().Get("RelayState"), rec.Result().Cookies()
}

// post sends a Response to the ACS and returns the redirect and the session cookie, if one was set.
func (e *samlEnv) post(samlResponse, relay string, cookies []*http.Cookie) (string, *http.Cookie) {
	form := url.Values{"SAMLResponse": {samlResponse}, "RelayState": {relay}}
	req := httptest.NewRequest("POST", "/auth/saml/corp/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if strings.HasSuffix(c.Name, "rampart_session") && c.Value != "" {
			return rec.Header().Get("Location"), c
		}
	}
	return rec.Header().Get("Location"), nil
}

func TestSAML_SignedAssertionSignsInAndCannotBeReplayed(t *testing.T) {
	e := newSAMLEnv(t)
	reqID, relay, cookies := e.start(t)
	resp := buildSAMLResponse(t, e.idpKey, samlResponseOpts{requestID: reqID, signAssertion: true, email: "alice@example.com", groups: []string{"devs"}})
	loc, sess := e.post(resp, relay, cookies)
	if sess == nil || loc != "/t/default/findings" {
		t.Fatalf("a signed assertion must sign in: location %q, session %v", loc, sess)
	}
	// The same Response again, with the same state cookie (a browser can resend it): the replay cache refuses it.
	loc, sess = e.post(resp, relay, cookies)
	if sess != nil || !strings.Contains(loc, "error=invalid_response") {
		t.Fatalf("a replayed assertion must be refused: location %q, session %v", loc, sess)
	}
}

func TestSAML_ResponseAndAssertionSignedSignsIn(t *testing.T) {
	e := newSAMLEnv(t)
	reqID, relay, cookies := e.start(t)
	resp := buildSAMLResponse(t, e.idpKey, samlResponseOpts{requestID: reqID, signAssertion: true, signResponse: true, email: "alice@example.com"})
	if _, sess := e.post(resp, relay, cookies); sess == nil {
		t.Fatal("a response with a signed assertion and a signed response must sign in")
	}
}

func TestSAML_RefusesWhatIsNotTrusted(t *testing.T) {
	other := newSAMLKey(t)
	cases := map[string]func(reqID string) samlResponseOpts{
		"nothing signed": func(id string) samlResponseOpts { return samlResponseOpts{requestID: id} },
		"only the response signed (docs/14: the assertion must be)": func(id string) samlResponseOpts {
			return samlResponseOpts{requestID: id, signResponse: true}
		},
		"signed by a key that is not in the metadata": func(id string) samlResponseOpts {
			return samlResponseOpts{requestID: id, signAssertion: true, signer: &other}
		},
		"NameID changed after signing": func(id string) samlResponseOpts {
			return samlResponseOpts{requestID: id, signAssertion: true, tamperNameID: "mallory@example.com"}
		},
		"another audience": func(id string) samlResponseOpts {
			return samlResponseOpts{requestID: id, signAssertion: true, audience: "https://other.test/sp"}
		},
		"expired": func(id string) samlResponseOpts {
			return samlResponseOpts{requestID: id, signAssertion: true, notOnOrAfter: time.Now().Add(-5 * time.Minute)}
		},
		"answers another request": func(string) samlResponseOpts {
			return samlResponseOpts{requestID: "_not-the-request", signAssertion: true}
		},
		"SHA-1 signature": func(id string) samlResponseOpts {
			return samlResponseOpts{requestID: id, signAssertion: true, sigMethod: dsig.RSASHA1SignatureMethod}
		},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			e := newSAMLEnv(t)
			reqID, relay, cookies := e.start(t)
			resp := buildSAMLResponse(t, e.idpKey, opts(reqID))
			loc, sess := e.post(resp, relay, cookies)
			if sess != nil || !strings.Contains(loc, "/login?error=") {
				t.Fatalf("must be refused: location %q, session %v", loc, sess)
			}
		})
	}
}

func TestSAML_IdPInitiatedAndWrongRelayStateAreRefused(t *testing.T) {
	e := newSAMLEnv(t)
	reqID, relay, cookies := e.start(t)
	resp := buildSAMLResponse(t, e.idpKey, samlResponseOpts{requestID: reqID, signAssertion: true})
	if loc, sess := e.post(resp, relay, nil); sess != nil || !strings.Contains(loc, "error=invalid_state") {
		t.Fatalf("without the state cookie (IdP-initiated) it must be refused: %q", loc)
	}
	if loc, sess := e.post(resp, "another-relay", cookies); sess != nil || !strings.Contains(loc, "error=invalid_state") {
		t.Fatalf("with another RelayState it must be refused: %q", loc)
	}
}

func TestSAML_MetadataUsesThePublicURLNotTheHostHeader(t *testing.T) {
	e := newSAMLEnv(t)
	req := httptest.NewRequest("GET", "/auth/saml/corp/metadata", nil)
	req.Host = "evil.example"
	req.Header.Set("X-Forwarded-Host", "evil.example")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "evil.example") || !strings.Contains(body, samlACS) || !strings.Contains(body, `entityID="`+samlAudience+`"`) {
		t.Fatalf("metadata: %d %s", rec.Code, body)
	}
	if !strings.Contains(body, `WantAssertionsSigned="true"`) {
		t.Errorf("metadata must ask for signed assertions: %s", body)
	}
}

func TestSAML_NotConfiguredWithoutPublicURL(t *testing.T) {
	h := auth.NewHandlers(auth.HandlerDeps{})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/auth/saml/corp/metadata", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("metadata without server.publicUrl: %d %s", rec.Code, rec.Body.String())
	}
}

func TestSAML_ArtifactBindingIsRefused(t *testing.T) {
	// crewjam would resolve SAMLart by calling the IdP; Rampart does not offer the artifact binding (D172).
	e := newSAMLEnv(t)
	_, relay, cookies := e.start(t)
	form := url.Values{"SAMLart": {"AAQAAA=="}, "RelayState": {relay}}
	req := httptest.NewRequest("POST", "/auth/saml/corp/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "/login?error=") {
		t.Fatalf("SAMLart must be refused: %d %q", rec.Code, loc)
	}
}
