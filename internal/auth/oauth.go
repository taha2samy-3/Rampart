package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"

	"github.com/google/uuid"

	"rampart/internal/clientip"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
)

// OAuthDeps is what the authorization server of the MCP endpoint needs (D242).
type OAuthDeps struct {
	Store    AssistantStore
	Sessions *SessionManager
	Tenants  interface {
		GetTenant(ctx context.Context, id uuid.UUID) (*domain.Tenant, error)
	}
	Audit AuditStore
	// PublicURL is server.publicUrl: the issuer. The addresses here are never taken from the Host header.
	PublicURL string
	// Fetch reads the document of a client that names itself by a URL. nil: such clients are not accepted, and the metadata says so.
	Fetch  *http.Client
	Logger *slog.Logger
}

// OAuth is a small OAuth 2.1 authorization server for AI assistants, and for nothing else: public clients, the authorization code with PKCE,
// and refresh tokens that change at every use. Whoever is signed in to Rampart, in whatever way, agrees on one page.
type OAuth struct {
	OAuthDeps
	seal cipher.AEAD
	now  func() time.Time

	mu    sync.Mutex
	known map[string]cachedClient
}

type oauthClient struct {
	ID        string   `json:"-"`
	Name      string   `json:"n"`
	Redirects []string `json:"r"`
}

type cachedClient struct {
	oauthClient
	until time.Time
}

const (
	registeredClient = "reg_"
	maxClientName    = 100
	maxRedirects     = 10
	maxClientDoc     = 32 << 10
	maxKnownClients  = 200
)

// ResourceURL is the address of the MCP endpoint, which its tokens are for.
func (o *OAuth) ResourceURL() string { return o.PublicURL + "/mcp" }

// MetadataURL is where a client learns whom to ask for a token (RFC 9728).
func (o *OAuth) MetadataURL() string {
	return o.PublicURL + "/.well-known/oauth-protected-resource/mcp"
}

// NewOAuth checks what it is given. key is the session key; the ids of clients are sealed with a key derived from it.
func NewOAuth(d OAuthDeps, key []byte) (*OAuth, error) {
	d.PublicURL = strings.TrimRight(d.PublicURL, "/")
	u, err := url.Parse(d.PublicURL)
	switch {
	case err != nil || u.Host == "":
		return nil, errors.New("server.publicUrl is not set, and assistants are sent there")
	case u.Scheme != "https" && !onThisMachine(u.Hostname()):
		return nil, errors.New("server.publicUrl is not https")
	case u.Path != "" || u.RawQuery != "":
		return nil, errors.New("server.publicUrl has a path")
	case d.Store == nil || d.Sessions == nil:
		return nil, errors.New("no sign-in method is configured")
	}
	k, err := hkdf.Key(sha256.New, key, nil, "rampart/oauth-client/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	return &OAuth{OAuthDeps: d, seal: aead, now: time.Now, known: map[string]cachedClient{}}, nil
}

// SetClock replaces the clock; for tests.
func (o *OAuth) SetClock(now func() time.Time) { o.now = now }

// RegisterRoutes mounts the endpoints.
func (o *OAuth) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", o.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", o.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", o.serverMetadata)
	mux.HandleFunc("POST /oauth/register", o.register)
	mux.HandleFunc("GET /oauth/authorize", o.authorize)
	mux.HandleFunc("POST /oauth/authorize", o.decide)
	mux.HandleFunc("POST /oauth/token", o.token)
	mux.HandleFunc("POST /oauth/revoke", o.revoke)
}

func (o *OAuth) resourceMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource": o.ResourceURL(), "authorization_servers": []string{o.PublicURL}, "scopes_supported": []string{"read"},
		"bearer_methods_supported": []string{"header"}, "resource_name": "Rampart",
	})
}

func (o *OAuth) serverMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": o.PublicURL, "authorization_endpoint": o.PublicURL + "/oauth/authorize", "token_endpoint": o.PublicURL + "/oauth/token",
		"registration_endpoint": o.PublicURL + "/oauth/register", "revocation_endpoint": o.PublicURL + "/oauth/revoke",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
		"revocation_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": []string{"read", "write"},
		"authorization_response_iss_parameter_supported": true, "client_id_metadata_document_supported": o.Fetch != nil,
	})
}

func oauthError(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": detail})
}

// checkRedirect allows https, and http to the machine of the person. It is what the MCP specification allows, and no more: an address of a
// scheme that an app claims can be claimed by another app.
func checkRedirect(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.User != nil || strings.Contains(raw, "#") || len(raw) > 2000:
		return fmt.Errorf("%q is not an address to come back to", shorten(raw, 100))
	case u.Scheme == "https", u.Scheme == "http" && onThisMachine(u.Hostname()):
		return nil
	}
	return fmt.Errorf("%q must be https, or http on localhost", shorten(raw, 100))
}

func onThisMachine(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// allows says whether the client registered this address. An app on the person's machine listens on whatever port is free (RFC 8252 section 7.3).
func (c oauthClient) allows(redirect string) bool {
	if checkRedirect(redirect) != nil {
		return false
	}
	return slices.ContainsFunc(c.Redirects, func(r string) bool { return r == redirect || withoutPort(r) == withoutPort(redirect) })
}

// withoutPort takes the port from an http address on this machine, and leaves every other one as it is.
func withoutPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || !onThisMachine(u.Hostname()) {
		return raw
	}
	u.Host = u.Hostname()
	return u.String()
}

// clean makes a name safe to show: on one line, not long, and without characters that change how the rest reads.
func cleanClientName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x2069 || r == 0xfeff {
			return -1
		}
		return r
	}, s)
	return shorten(strings.Join(strings.Fields(s), " "), maxClientName)
}

func newClient(name string, redirects []string) (oauthClient, error) {
	c := oauthClient{Name: cleanClientName(name), Redirects: redirects}
	if len(redirects) == 0 || len(redirects) > maxRedirects {
		return c, fmt.Errorf("redirect_uris: 1 to %d", maxRedirects)
	}
	for _, r := range redirects {
		if err := checkRedirect(r); err != nil {
			return c, fmt.Errorf("redirect_uris: %w", err)
		}
	}
	return c, nil
}

// register is dynamic client registration (RFC 7591), for clients that cannot name themselves by a URL. Nothing is stored: the id is what was
// registered, sealed. So nobody can fill a table by asking, and every replica knows every client.
func (o *OAuth) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "The body is not a client in JSON.")
		return
	}
	c, err := newClient(in.Name, in.Redirects)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
		return
	}
	plain, err := json.Marshal(c)
	nonce := make([]byte, o.seal.NonceSize())
	if _, rerr := rand.Read(nonce); err != nil || rerr != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":   registeredClient + base64.RawURLEncoding.EncodeToString(o.seal.Seal(nonce, nonce, plain, nil)),
		"client_name": c.Name, "redirect_uris": c.Redirects, "client_id_issued_at": o.now().Unix(),
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	})
}

// client finds out who asks: a client that was registered here, or one that names itself by the URL of its document.
func (o *OAuth) client(ctx context.Context, id string) (oauthClient, error) {
	if sealed, ok := strings.CutPrefix(id, registeredClient); ok {
		raw, err := base64.RawURLEncoding.DecodeString(sealed)
		if err != nil || len(raw) < o.seal.NonceSize() {
			return oauthClient{}, errors.New("this client is not registered here")
		}
		n := o.seal.NonceSize()
		plain, err := o.seal.Open(nil, raw[:n], raw[n:], nil)
		c := oauthClient{ID: id}
		if err != nil || json.Unmarshal(plain, &c) != nil {
			return oauthClient{}, errors.New("this client is not registered here")
		}
		return c, nil
	}
	if o.Fetch == nil || !strings.HasPrefix(id, "https://") {
		return oauthClient{}, errors.New("this client is not registered here")
	}
	return o.clientDocument(ctx, id)
}

// clientDocument reads the document of a client that names itself by a URL (draft-ietf-oauth-client-id-metadata-document-00).
func (o *OAuth) clientDocument(ctx context.Context, id string) (oauthClient, error) {
	u, err := url.Parse(id)
	if err != nil || u.Host == "" || u.Path == "" || u.Path == "/" || u.User != nil || u.Fragment != "" || len(id) > 500 ||
		slices.ContainsFunc(strings.Split(u.Path, "/"), func(s string) bool { return s == "." || s == ".." }) {
		return oauthClient{}, errors.New("the id of the client is not the address of a document")
	}
	now := o.now()
	o.mu.Lock()
	hit, ok := o.known[id]
	o.mu.Unlock()
	if ok && now.Before(hit.until) {
		return hit.oauthClient, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return oauthClient{}, errors.New("the id of the client is not the address of a document")
	}
	req.Header.Set("Accept", "application/json")
	cl := *o.Fetch
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // the document is at that address, or nowhere
	res, err := cl.Do(req)
	if err != nil {
		o.Logger.Warn("mcp: the document of a client could not be read", "client", id, "error", err)
		return oauthClient{}, errors.New("the document that describes this client could not be read")
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxClientDoc+1))
	typ, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || res.StatusCode != http.StatusOK || len(body) > maxClientDoc || typ != "application/json" && !strings.HasSuffix(typ, "+json") {
		return oauthClient{}, errors.New("the document that describes this client could not be read")
	}
	var doc struct {
		ID        string   `json:"client_id"`
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
		Secret    string   `json:"client_secret"`
	}
	if json.Unmarshal(body, &doc) != nil || doc.ID != id || doc.Secret != "" {
		return oauthClient{}, errors.New("the document at that address describes another client")
	}
	c, err := newClient(doc.Name, doc.Redirects)
	if err != nil {
		return oauthClient{}, err
	}
	c.ID = id
	o.mu.Lock()
	if len(o.known) >= maxKnownClients {
		clear(o.known)
	}
	o.known[id] = cachedClient{c, now.Add(10 * time.Minute)}
	o.mu.Unlock()
	return c, nil
}

// request is an authorization request that may be answered at its address.
type authRequest struct {
	Client    oauthClient
	Redirect  string
	State     string
	Challenge string
}

// read checks an authorization request. Until the client and the address are known to belong together, what is wrong is said on a page and
// nobody is sent anywhere. false: it was answered.
func (o *OAuth) read(w http.ResponseWriter, r *http.Request, q url.Values) (authRequest, bool) {
	c, err := o.client(r.Context(), q.Get("client_id"))
	if err != nil {
		o.refuse(w, err.Error())
		return authRequest{}, false
	}
	a := authRequest{Client: c, Redirect: q.Get("redirect_uri"), State: q.Get("state"), Challenge: q.Get("code_challenge")}
	if !c.allows(a.Redirect) {
		o.refuse(w, "the address to come back to is not one of those the client registered")
		return a, false
	}
	switch {
	case q.Get("response_type") != "code":
		o.back(w, r, a, url.Values{"error": {"unsupported_response_type"}})
	case a.Challenge == "" || q.Get("code_challenge_method") != "S256" || len(a.Challenge) != 43:
		o.back(w, r, a, url.Values{"error": {"invalid_request"}, "error_description": {"PKCE with S256 is needed"}})
	case len(a.State) > 2000:
		o.back(w, r, a, url.Values{"error": {"invalid_request"}})
	case !o.isResource(q["resource"]):
		o.back(w, r, a, url.Values{"error": {"invalid_target"}})
	default:
		return a, true
	}
	return a, false
}

// isResource: a token is for the MCP endpoint only. A client that does not say what it wants a token for gets it for that.
func (o *OAuth) isResource(vs []string) bool {
	return !slices.ContainsFunc(vs, func(v string) bool {
		v = strings.TrimRight(v, "/")
		return !strings.EqualFold(v, o.ResourceURL()) && !strings.EqualFold(v, o.PublicURL)
	})
}

// back sends the person back to the client with an answer.
func (o *OAuth) back(w http.ResponseWriter, r *http.Request, a authRequest, q url.Values) {
	u, err := url.Parse(a.Redirect)
	if err != nil {
		o.refuse(w, "the address to come back to is not one")
		return
	}
	all := u.Query()
	for k, v := range q {
		all[k] = v
	}
	if a.State != "" {
		all.Set("state", a.State)
	}
	all.Set("iss", o.PublicURL) // RFC 9207
	u.RawQuery = all.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (o *OAuth) page(w http.ResponseWriter, status int, formTo string, t *template.Template, data any) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	// A browser holds the redirect that answers a form against form-action too.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"+formTo)
	w.WriteHeader(status)
	if err := t.Execute(w, data); err != nil {
		o.Logger.Warn("mcp: writing the page failed", "error", err)
	}
}

func (o *OAuth) refuse(w http.ResponseWriter, why string) {
	o.page(w, http.StatusBadRequest, "", refusedPage, why)
}

type consent struct {
	Client, Host, Person, Tenant, CSRF string
	Local                              bool
	Named                              bool // it is known by its address, and not only by the name it gives itself
	Params                             url.Values
}

// authorize asks the person who is signed in.
func (o *OAuth) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a, ok := o.read(w, r, q)
	if !ok {
		return
	}
	p, err := o.Sessions.Principal(r)
	if err != nil {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	u, _ := url.Parse(a.Redirect)
	d := consent{Client: a.Client.Name, Host: u.Hostname(), Person: p.Email, CSRF: o.Sessions.CSRFToken(p.Session.ID), Local: onThisMachine(u.Hostname()), Params: url.Values{}}
	if d.Person == "" {
		d.Person = p.Name
	}
	if d.Client == "" {
		d.Client = "An application without a name"
	}
	if c, err := url.Parse(a.Client.ID); err == nil && c.Scheme == "https" {
		d.Client, d.Named = d.Client+" ("+c.Hostname()+")", true
	}
	if o.Tenants != nil {
		if t, err := o.Tenants.GetTenant(r.Context(), p.Session.TenantID); err == nil && t != nil {
			d.Tenant = t.DisplayName
			if d.Tenant == "" {
				d.Tenant = t.Slug
			}
		}
	}
	for _, k := range []string{"client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "response_type", "resource"} {
		if v := q.Get(k); v != "" {
			d.Params.Set(k, v)
		}
	}
	formTo := u.Scheme + "://" + u.Host
	if strings.HasPrefix(u.Host, "[") {
		formTo = u.Scheme + ":" // a policy has no way to write an IPv6 address
	}
	o.page(w, http.StatusOK, " "+formTo, consentPage, d)
}

// decide takes the answer. Everything is checked again: the form came through the browser.
func (o *OAuth) decide(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		o.refuse(w, "the form could not be read")
		return
	}
	p, err := o.Sessions.Principal(r)
	if err != nil {
		o.refuse(w, "you are no longer signed in; start again from the application")
		return
	}
	if !o.Sessions.CheckCSRF(r, p.Session.ID) {
		o.page(w, http.StatusForbidden, "", refusedPage, "the form is not from this page; start again from the application")
		return
	}
	a, ok := o.read(w, r, r.PostForm)
	if !ok {
		return
	}
	if r.PostForm.Get("decision") != "allow" {
		o.back(w, r, a, url.Values{"error": {"access_denied"}})
		return
	}
	now := o.now().UTC()
	code, hash, err := newAssistantSecret(assistantCode, p.Session.TenantID)
	g := AssistantGrant{
		ID: domain.NewID(), TenantID: p.Session.TenantID, UserID: p.Session.UserID, ClientID: a.Client.ID, ClientName: a.Client.Name, RedirectURI: a.Redirect,
		MayWrite: r.PostForm.Get("write") == "yes", CodeHash: hash, CodeChallenge: a.Challenge, CodeExpiresAt: now.Add(assistantCodeLife),
		IdP: p.Session.IdP, Groups: p.Session.Groups, CreatedAt: now, ExpiresAt: now.Add(assistantGrantLife),
	}
	if err == nil {
		err = o.Store.CreateAssistantGrant(r.Context(), g)
	}
	if err != nil {
		o.Logger.Error("mcp: an agreement was not kept", "error", err)
		o.back(w, r, a, url.Values{"error": {"server_error"}})
		return
	}
	o.audit(r, g, "assistant.connect", p.Email)
	o.back(w, r, a, url.Values{"code": {code}})
}

func (o *OAuth) audit(r *http.Request, g AssistantGrant, action, actor string) {
	if o.Audit == nil {
		return
	}
	if err := o.Audit.RecordAudit(r.Context(), AuditEvent{TenantID: g.TenantID, Actor: actor, Action: action, ResourceType: "assistant", ResourceID: g.ID.String(),
		Detail: map[string]any{"client": g.ClientName, "address": g.RedirectURI, "may_write": g.MayWrite}, IP: clientip.Of(r), UserAgent: shorten(r.UserAgent(), 200)}); err != nil {
		o.Logger.Error("audit write failed", "action", action, "err", err)
	}
}

func scopeOf(g *AssistantGrant) string {
	if g.MayWrite {
		return "read write"
	}
	return "read"
}

// token exchanges a code, or a refresh token.
func (o *OAuth) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "The body is not a form.")
		return
	}
	f := r.PostForm
	if !o.isResource(f["resource"]) {
		oauthError(w, http.StatusBadRequest, "invalid_target", "Tokens are given for "+o.ResourceURL()+" only.")
		return
	}
	now, clientID := o.now().UTC(), f.Get("client_id")
	var g *AssistantGrant
	var tenantID uuid.UUID
	var access, refresh string
	var t AssistantTokens
	var err error
	switch f.Get("grant_type") {
	case "authorization_code":
		if tenantID, err = assistantTenant(assistantCode, f.Get("code")); err == nil {
			if access, refresh, t, err = newAssistantTokens(tenantID, now); err == nil {
				g, err = o.Store.ExchangeAssistantCode(r.Context(), tenantID, HashToken(f.Get("code")), func(g AssistantGrant) error {
					if g.ClientID != clientID || g.RedirectURI != f.Get("redirect_uri") || !verifyPKCE(f.Get("code_verifier"), g.CodeChallenge) {
						return errAssistantClient
					}
					return nil
				}, t, now)
			}
		}
	case "refresh_token":
		if tenantID, err = assistantTenant(assistantRefresh, f.Get("refresh_token")); err == nil {
			if access, refresh, t, err = newAssistantTokens(tenantID, now); err == nil {
				g, err = o.Store.RefreshAssistantGrant(r.Context(), tenantID, HashToken(f.Get("refresh_token")), clientID, t, now)
			}
		}
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "")
		return
	}
	if errors.Is(err, ErrUnauthorized) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "Connect again.")
		return
	}
	if err != nil {
		o.Logger.Error("mcp: a token was not given", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(assistantAccessLife.Seconds()), "refresh_token": refresh, "scope": scopeOf(g),
	})
}

// revoke ends what a token belongs to (RFC 7009). A token that is not known is answered the same.
func (o *OAuth) revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "The body is not a form.")
		return
	}
	raw := r.PostForm.Get("token")
	for _, prefix := range []string{assistantAccess, assistantRefresh} {
		if tenantID, err := assistantTenant(prefix, raw); err == nil {
			if err := o.Store.RevokeAssistantToken(r.Context(), tenantID, HashToken(raw), r.PostForm.Get("client_id")); err != nil {
				oauthError(w, http.StatusServiceUnavailable, "server_error", "")
				return
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// Challenge answers a request to the MCP endpoint without a good token, and says where to get one (RFC 9728 section 5.1).
func (o *OAuth) Challenge(w http.ResponseWriter, sent bool) {
	v := `Bearer resource_metadata="` + o.MetadataURL() + `", scope="read"`
	if sent {
		v += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", v)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = httpjson.Encode(w, map[string]any{"type": problemBase + "unauthorized", "title": "Connect to Rampart first", "status": http.StatusUnauthorized})
}

const pageStyle = `<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><style>
:root { color-scheme: light dark; --bg: #f5f6fa; --panel: #ffffff; --ink: #1b1e2b; --ink2: #5a6072; --line: #d9dce6; --go: #4353d6; --go-ink: #ffffff; --note: #8a4b04; }
@media (prefers-color-scheme: dark) { :root { --bg: #14171f; --panel: #1b1f2a; --ink: #eceef5; --ink2: #a3a9ba; --line: #333949; --go: #8c96ff; --go-ink: #14171f; --note: #f0b35c; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px 16px; background: var(--bg); color: var(--ink); font: 15px/1.55 "Red Hat Text", system-ui, sans-serif; }
main { width: 100%; max-width: 460px; background: var(--panel); border: 1px solid var(--line); border-radius: 4px; padding: 28px; }
h1 { font-size: 20px; line-height: 1.3; margin: 0 0 12px; overflow-wrap: anywhere; }
p { margin: 0 0 14px; } .quiet { color: var(--ink2); } .note { color: var(--note); }
dl { margin: 0 0 18px; border-top: 1px solid var(--line); } dl div { display: flex; gap: 16px; padding: 9px 0; border-bottom: 1px solid var(--line); }
dt { flex: 0 0 112px; color: var(--ink2); } dd { margin: 0; overflow-wrap: anywhere; }
label { display: flex; gap: 10px; align-items: flex-start; margin: 0 0 20px; } input[type=checkbox] { width: 17px; height: 17px; margin: 3px 0 0; accent-color: var(--go); }
.do { display: flex; gap: 10px; } button { flex: 1; font: inherit; font-weight: 600; padding: 10px 14px; border-radius: 3px; border: 1px solid var(--line); background: transparent; color: var(--ink); cursor: pointer; }
button.go { background: var(--go); border-color: var(--go); color: var(--go-ink); } :focus-visible { outline: 2px solid var(--go); outline-offset: 2px; }
</style>`

var consentPage = template.Must(template.New("consent").Parse(`<!DOCTYPE html><html lang="en"><head><title>Connect an assistant to Rampart</title>` + pageStyle + `</head><body><main>
<h1>{{.Client}} wants to read Rampart in your name</h1>
<p>It will see the findings, applications and packages that you see, and can send them to the company that runs it.</p>
<dl>
<div><dt>You are</dt><dd>{{.Person}}</dd></div>
{{if .Tenant}}<div><dt>Tenant</dt><dd>{{.Tenant}}</dd></div>{{end}}
<div><dt>Goes back to</dt><dd>{{.Host}}{{if .Local}} (this computer){{end}}</dd></div>
<div><dt>Lasts</dt><dd>30 days, or until you disconnect it</dd></div>
</dl>
{{if or .Local (not .Named)}}<p class="note">The name is what the application calls itself. Allow it only if you just started this yourself.</p>{{end}}
<form method="post" action="/oauth/authorize">
{{range $k, $v := .Params}}{{range $v}}<input type="hidden" name="{{$k}}" value="{{.}}">{{end}}{{end}}
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<label><input type="checkbox" name="write" value="yes"><span>Let it change findings too<br><span class="quiet">Their state, their owner and notes, as far as you may. Every change is in the audit log under your name.</span></span></label>
<div class="do"><button type="submit" name="decision" value="deny">Cancel</button><button class="go" type="submit" name="decision" value="allow">Allow</button></div>
</form></main></body></html>`))

var refusedPage = template.Must(template.New("refused").Parse(`<!DOCTYPE html><html lang="en"><head><title>Not connected</title>` + pageStyle + `</head><body><main>
<h1>The assistant was not connected</h1>
<p>Reason: {{.}}.</p>
<p class="quiet">Nothing was shared. You can close this page.</p>
</main></body></html>`))
