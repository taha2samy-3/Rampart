package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
)

// ErrCSRF is returned when a state-changing request authenticated by a cookie lacks a valid CSRF token.
var ErrCSRF = errors.New("auth: missing or invalid CSRF token")

// SessionConfig configures browser sessions (doc 14 section 2).
type SessionConfig struct {
	Key      []byte        // 32 bytes: signs CSRF tokens and seals the login state
	Secure   bool          // true when the public URL is https: Secure cookies with the __Host- prefix
	Idle     time.Duration // default 8 h
	Absolute time.Duration // default 24 h
}

// SessionManager creates and validates sessions carried by an opaque, HttpOnly cookie.
type SessionManager struct {
	store IdentityStore
	cfg   SessionConfig
	now   func() time.Time
}

// NewSessionManager validates the configuration and applies the doc 14 defaults.
func NewSessionManager(store IdentityStore, cfg SessionConfig) (*SessionManager, error) {
	if len(cfg.Key) != 32 {
		return nil, fmt.Errorf("auth: session key must be 32 bytes, got %d", len(cfg.Key))
	}
	if cfg.Idle <= 0 {
		cfg.Idle = 8 * time.Hour
	}
	if cfg.Absolute <= 0 {
		cfg.Absolute = 24 * time.Hour
	}
	return &SessionManager{store: store, cfg: cfg, now: time.Now}, nil
}

// SetClock replaces the clock; for tests.
func (m *SessionManager) SetClock(now func() time.Time) { m.now = now }

// CookieName is `__Host-rampart_session` over https (host-bound, Secure, Path=/), plain otherwise (local http).
func (m *SessionManager) CookieName() string { return m.cookie("rampart_session") }

func (m *SessionManager) loginCookieName() string { return m.cookie("rampart_login") }

func (m *SessionManager) cookie(base string) string {
	if m.cfg.Secure {
		return "__Host-" + base
	}
	return base
}

// Create stores a new session and returns the cookie value: <tenant-uuid-hex>.<256-bit secret>.
// The tenant is in the cookie so the lookup can run under that tenant's row-level security.
func (m *SessionManager) Create(ctx context.Context, tenantID, userID uuid.UUID) (string, SessionRecord, error) {
	return m.CreateFederated(ctx, tenantID, userID, IdPLink{}, "", nil, SessionLimits{})
}

// SessionLimits are the timeouts an identity provider sets for its sessions (D227); 0 sets none. They only shorten the
// server's: a tenant's provider cannot keep people signed in for longer than the platform allows.
type SessionLimits struct{ Idle, Absolute time.Duration }

// CreateFederated is Create for a sign-in through an identity provider: the session keeps the link to the provider
// (D199), the OIDC ID token, if any, sealed for this session only, and the groups the provider gave (D213).
func (m *SessionManager) CreateFederated(ctx context.Context, tenantID, userID uuid.UUID, link IdPLink, idToken string, groups []string, limits SessionLimits) (string, SessionRecord, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", SessionRecord{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(secret)
	now := m.now().UTC()
	rec := SessionRecord{
		ID: domain.NewID(), TenantID: tenantID, UserID: userID, TokenHash: HashToken(raw),
		ExpiresAt: now.Add(shorter(m.cfg.Absolute, limits.Absolute)), LastSeenAt: now, CreatedAt: now, Idle: limits.Idle,
	}
	rec.Groups, _ = SessionGroups(groups)
	if link.Federated() {
		rec.IdP = IdPLink{ID: link.ID, Name: link.Name, Subject: link.Subject, Session: link.Session}
		if idToken != "" {
			sealed, err := m.sealIDToken(rec.ID, idToken)
			if err != nil {
				return "", SessionRecord{}, err
			}
			rec.IdP.Token = sealed
		}
	}
	if err := m.store.CreateSession(ctx, rec); err != nil {
		return "", SessionRecord{}, err
	}
	return hex.EncodeToString(tenantID[:]) + "." + raw, rec, nil
}

func shorter(server, provider time.Duration) time.Duration {
	if provider > 0 && provider < server {
		return provider
	}
	return server
}

func parseSessionCookie(v string) (uuid.UUID, string, error) {
	hexTenant, secret, ok := strings.Cut(v, ".")
	if !ok || len(hexTenant) != 32 || secret == "" {
		return uuid.Nil, "", ErrUnauthorized
	}
	b, err := hex.DecodeString(hexTenant)
	if err != nil {
		return uuid.Nil, "", ErrUnauthorized
	}
	id, err := uuid.FromBytes(b)
	if err != nil || id == domain.NilID {
		return uuid.Nil, "", ErrUnauthorized
	}
	return id, secret, nil
}

// Principal returns the session behind the request cookie. It enforces the absolute and idle
// timeouts, and treats a removed membership or disabled user as a revoked session.
func (m *SessionManager) Principal(r *http.Request) (*SessionPrincipal, error) {
	c, err := r.Cookie(m.CookieName())
	if err != nil || c.Value == "" {
		return nil, ErrUnauthorized
	}
	tenantID, secret, err := parseSessionCookie(c.Value)
	if err != nil {
		return nil, ErrUnauthorized
	}
	p, err := m.store.LookupSession(r.Context(), tenantID, HashToken(secret))
	if err != nil || p == nil {
		return nil, ErrUnauthorized
	}
	now := m.now().UTC()
	s := p.Session
	idle := shorter(m.cfg.Idle, s.Idle)
	// Skip redundant TouchSession writes within the coalesce interval, but enforce the configured idle timeout strictly.
	coalesce := time.Minute
	if idle <= coalesce {
		coalesce = 0
	}
	if now.After(s.ExpiresAt) || now.Sub(s.LastSeenAt) > idle {
		_ = m.store.DeleteSession(r.Context(), s.TenantID, s.ID)
		return nil, ErrUnauthorized
	}
	if coalesce == 0 || now.Sub(s.LastSeenAt) > coalesce { // a write per request would be wasteful
		_ = m.store.TouchSession(r.Context(), s.TenantID, s.ID, now)
	}
	return p, nil
}

// Delete ends a session.
func (m *SessionManager) Delete(ctx context.Context, s SessionRecord) error {
	return m.store.DeleteSession(ctx, s.TenantID, s.ID)
}

// CSRFToken is bound to the session: HMAC(key, "csrf" || session id). The SPA reads it from
// GET /auth/session and sends it as X-CSRF-Token on every mutating request.
func (m *SessionManager) CSRFToken(sessionID uuid.UUID) string {
	mac := hmac.New(sha256.New, m.cfg.Key)
	mac.Write([]byte("csrf\x1f"))
	mac.Write(sessionID[:])
	return hex.EncodeToString(mac.Sum(nil))
}

// CheckCSRFToken reports whether token is valid for sessionID.
func (m *SessionManager) CheckCSRFToken(token string, sessionID uuid.UUID) bool {
	return token != "" && hmac.Equal([]byte(token), []byte(m.CSRFToken(sessionID)))
}

// CheckCSRF reports whether the request carries the CSRF token of the session (via header or form value).
func (m *SessionManager) CheckCSRF(r *http.Request, sessionID uuid.UUID) bool {
	got := r.Header.Get("X-CSRF-Token")
	if got == "" {
		got = r.PostFormValue("csrf_token")
	}
	return m.CheckCSRFToken(got, sessionID)
}

// SetCookie sets the session cookie: HttpOnly, SameSite=Lax, Path=/ (and Secure over https).
func (m *SessionManager) SetCookie(w http.ResponseWriter, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Value: value, Path: "/", Expires: expires, HttpOnly: true,
		Secure: m.cfg.Secure, SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes the session cookie.
func (m *SessionManager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: m.cfg.Secure, SameSite: http.SameSiteLaxMode,
	})
}

// idTokenAEAD seals the ID tokens kept with sessions. Its key is derived apart from the login state's, so a sealed
// token cannot be passed off as a login state, nor the reverse.
func (m *SessionManager) idTokenAEAD() (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, m.cfg.Key, nil, "rampart/session-id-token/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealIDToken seals an ID token for one session: the session id is the additional data, so the bytes copied to
// another session's row do not open.
func (m *SessionManager) sealIDToken(sessionID uuid.UUID, token string) ([]byte, error) {
	g, err := m.idTokenAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, []byte(token), sessionID[:]), nil
}

// OpenIDToken opens the ID token sealed with a session; "" when there is none.
func (m *SessionManager) OpenIDToken(rec SessionRecord) (string, error) {
	if len(rec.IdP.Token) == 0 {
		return "", nil
	}
	g, err := m.idTokenAEAD()
	if err != nil {
		return "", err
	}
	if len(rec.IdP.Token) < g.NonceSize() {
		return "", errors.New("session: sealed ID token is too short")
	}
	plain, err := g.Open(nil, rec.IdP.Token[:g.NonceSize()], rec.IdP.Token[g.NonceSize():], rec.ID[:])
	if err != nil {
		return "", errors.New("session: the ID token does not open for this session")
	}
	return string(plain), nil
}

// loginState is what the login redirect remembers until the callback (doc 14 section 2, step 1).
type loginState struct {
	State    string    `json:"s"`
	Nonce    string    `json:"n"`
	Verifier string    `json:"v"`
	Tenant   string    `json:"t"`
	ReturnTo string    `json:"r"`
	Expires  time.Time `json:"e"`
	IdP      string    `json:"idp,omitempty"`
	// RequestID is the ID of the SAML AuthnRequest sent, which the Response must answer (InResponseTo, docs/14 §5).
	RequestID string `json:"rid,omitempty"`
}

func (m *SessionManager) sealer() (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, m.cfg.Key, nil, "rampart/login-state/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (m *SessionManager) setLoginState(w http.ResponseWriter, st loginState) error {
	return m.setStateCookie(w, m.loginCookieName(), "/", http.SameSiteLaxMode, st)
}

// takeLoginState reads, opens and clears the login-state cookie. It is single use.
func (m *SessionManager) takeLoginState(w http.ResponseWriter, r *http.Request) (loginState, error) {
	return m.takeStateCookie(w, r, m.loginCookieName(), "/", http.SameSiteLaxMode)
}

// samlStateSameSite is the SameSite mode of the SAML login state. The IdP returns the browser with a cross-site
// POST to the ACS, which does not carry a Lax cookie; None does, but browsers accept it only on a Secure cookie, so
// over plain http (development, where IdP and Rampart are usually the same site) it stays Lax (D172).
func (m *SessionManager) samlStateSameSite() http.SameSite {
	if m.cfg.Secure {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

// setSAMLLoginState stores the SAML login state. Path must be "/" because __Host- cookies require it (RFC 6265bis).
func (m *SessionManager) setSAMLLoginState(w http.ResponseWriter, st loginState) error {
	return m.setStateCookie(w, m.loginCookieName()+"_saml", "/", m.samlStateSameSite(), st)
}

// takeSAMLLoginState reads, opens and clears the SAML login state. It is single use.
func (m *SessionManager) takeSAMLLoginState(w http.ResponseWriter, r *http.Request) (loginState, error) {
	return m.takeStateCookie(w, r, m.loginCookieName()+"_saml", "/", m.samlStateSameSite())
}

// setSAMLLogoutState remembers Rampart's LogoutRequest until the IdP's LogoutResponse comes back (D199).
func (m *SessionManager) setSAMLLogoutState(w http.ResponseWriter, st loginState) error {
	return m.setStateCookie(w, m.loginCookieName()+"_slo", "/", m.samlStateSameSite(), st)
}

// takeSAMLLogoutState reads, opens and clears the SAML logout state. It is single use.
func (m *SessionManager) takeSAMLLogoutState(w http.ResponseWriter, r *http.Request) (loginState, error) {
	return m.takeStateCookie(w, r, m.loginCookieName()+"_slo", "/", m.samlStateSameSite())
}

func (m *SessionManager) setStateCookie(w http.ResponseWriter, name, path string, sameSite http.SameSite, st loginState) error {
	g, err := m.sealer()
	if err != nil {
		return err
	}
	plain, _ := json.Marshal(st)
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := g.Seal(nonce, nonce, plain, nil)
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: base64.RawURLEncoding.EncodeToString(sealed), Path: path,
		MaxAge: 600, HttpOnly: true, Secure: m.cfg.Secure, SameSite: sameSite,
	})
	return nil
}

func (m *SessionManager) takeStateCookie(w http.ResponseWriter, r *http.Request, name, path string, sameSite http.SameSite) (loginState, error) {
	var st loginState
	c, err := r.Cookie(name)
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: m.cfg.Secure, SameSite: sameSite})
	if err != nil {
		return st, ErrUnauthorized
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	g, gerr := m.sealer()
	if err != nil || gerr != nil || len(raw) < g.NonceSize() {
		return st, ErrUnauthorized
	}
	plain, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	if err != nil || json.Unmarshal(plain, &st) != nil || m.now().After(st.Expires) {
		return loginState{}, ErrUnauthorized
	}
	return st, nil
}

// SafeReturnTo accepts only same-origin absolute paths. Anything else becomes "/".
func SafeReturnTo(v string) string {
	if v == "" || v[0] != '/' || strings.HasPrefix(v, "//") || strings.ContainsAny(v, "\\\r\n\t") {
		return "/"
	}
	return v
}
