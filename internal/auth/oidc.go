package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig is the static identity provider of Phase 1 (D8, D6 auth.oidc.*).
type OIDCConfig struct {
	Issuer               string
	ClientID             string
	ClientSecret         string
	RedirectURL          string
	Scopes               []string // default: openid profile email
	GroupsClaim          string   // default: groups
	RequireEmailVerified bool
	EmailClaim           string   // default: email
	NameClaim            string   // default: name
	AcrValues            []string // authentication contexts to ask for; the ID token's acr must be one of them (D227)
}

// Claims are the mapped identity attributes (doc 14 section 3).
type Claims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	// SessionID is the provider's session: the OIDC sid claim, or the SAML SessionIndex (D199). It may be empty.
	SessionID string
	// IDToken is the raw OIDC ID token, kept sealed with the session for the logout's id_token_hint (D199).
	IDToken string
}

// OIDCClient is the OIDC relying party. Discovery is lazy and retried, so the platform can start
// before its identity provider is reachable and login recovers without a restart.
type OIDCClient struct {
	cfg OIDCConfig

	mu         sync.Mutex
	oauth      *oauth2.Config
	verifier   *oidc.IDTokenVerifier
	provider   *oidc.Provider
	endSession string // the discovery document's end_session_endpoint, "" when the provider has none
}

// NewOIDCClient applies defaults. It does not contact the issuer.
func NewOIDCClient(cfg OIDCConfig) *OIDCClient {
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.NameClaim == "" {
		cfg.NameClaim = "name"
	}
	return &OIDCClient{cfg: cfg}
}

// Issuer returns the configured issuer.
func (c *OIDCClient) Issuer() string { return c.cfg.Issuer }

func (c *OIDCClient) ready(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.oauth != nil {
		return c.oauth, c.verifier, nil
	}
	p, err := oidc.NewProvider(ctx, c.cfg.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc discovery for %s: %w", c.cfg.Issuer, err)
	}
	c.oauth = &oauth2.Config{
		ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: c.cfg.RedirectURL, Scopes: c.cfg.Scopes,
	}
	c.verifier = p.Verifier(&oidc.Config{ClientID: c.cfg.ClientID})
	c.provider = p
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if p.Claims(&meta) == nil {
		c.endSession = meta.EndSession
	}
	return c.oauth, c.verifier, nil
}

// AuthCodeURL builds the authorization request with state, nonce and a PKCE S256 challenge.
func (c *OIDCClient) AuthCodeURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	o, _, err := c.ready(ctx)
	if err != nil {
		return "", err
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if len(c.cfg.AcrValues) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(c.cfg.AcrValues, " ")))
	}
	return o.AuthCodeURL(state, opts...), nil
}

// Exchange trades the code (with the PKCE verifier) and validates the ID token: signature against
// the cached JWKS, iss, aud, exp and nonce (doc 14 section 2, step 3).
func (c *OIDCClient) Exchange(ctx context.Context, code, verifier, wantNonce string) (*Claims, error) {
	o, v, err := c.ready(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := o.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("code exchange: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("token response has no id_token")
	}
	idt, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("id token: %w", err)
	}
	if idt.Nonce != wantNonce {
		return nil, errors.New("id token nonce mismatch")
	}
	var all map[string]any
	if err := idt.Claims(&all); err != nil {
		return nil, err
	}
	cl := &Claims{Issuer: idt.Issuer, Subject: idt.Subject}
	cl.Email, _ = all[c.cfg.EmailClaim].(string)
	cl.EmailVerified, _ = all["email_verified"].(bool)
	cl.Name, _ = all[c.cfg.NameClaim].(string)
	cl.Groups = stringList(all[c.cfg.GroupsClaim])
	cl.SessionID, _ = all["sid"].(string)
	cl.IDToken = raw
	if c.cfg.RequireEmailVerified && cl.Email != "" && !cl.EmailVerified {
		return nil, ErrEmailUnverified
	}
	// acr_values is a wish the provider may ignore (OpenID Connect Core 1.0 section 3.1.2.1), so the answer is checked.
	if acr, _ := all["acr"].(string); len(c.cfg.AcrValues) > 0 && !slices.Contains(c.cfg.AcrValues, acr) {
		return nil, fmt.Errorf("%w: the ID token says %q", ErrAcrNotMet, acr)
	}
	return cl, nil
}

// ErrEmailUnverified is returned when the IdP does not vouch for the email address.
var ErrEmailUnverified = errors.New("email is not verified by the identity provider")

// ErrAcrNotMet is returned when the person did not sign in at the provider in one of the ways oidc.acrValues asks for.
var ErrAcrNotMet = errors.New("the sign-in does not meet oidc.acrValues")

func stringList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{t}
	}
	return nil
}

// EndSessionURL is the RP-initiated logout request (OpenID Connect RP-Initiated Logout 1.0 section 2): the provider's
// end_session_endpoint with id_token_hint, client_id and post_logout_redirect_uri. "" when the provider has no
// end_session_endpoint, or discovery fails: logout then ends only Rampart's session.
func (c *OIDCClient) EndSessionURL(ctx context.Context, idTokenHint, postLogoutRedirect string) string {
	if _, _, err := c.ready(ctx); err != nil {
		return ""
	}
	c.mu.Lock()
	end := c.endSession
	c.mu.Unlock()
	u, err := url.Parse(end)
	if end == "" || err != nil || u.Scheme != "https" && !isLoopback(u.Hostname()) {
		return ""
	}
	q := u.Query()
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	q.Set("client_id", c.cfg.ClientID)
	if postLogoutRedirect != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirect)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func isLoopback(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

// LogoutToken is a verified OIDC Back-Channel Logout token: the provider ended the session sid, or every session of
// sub (OpenID Connect Back-Channel Logout 1.0 section 2.4).
type LogoutToken struct {
	Issuer    string
	Subject   string
	SessionID string
	JTI       string
	IssuedAt  time.Time
}

// backchannelLogoutEvent is the member of the events claim that makes a JWT a logout token.
const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// logoutTokenMaxAge bounds how old (or how far in the future) a logout token's iat may be.
const logoutTokenMaxAge = 5 * time.Minute

// VerifyLogoutToken validates a logout token as section 2.6 says: the signature with the provider's keys, iss, aud,
// iat, exp when present, a sub or a sid, the back-channel logout event, and no nonce (so an ID token is never taken
// for a logout token). jti is required, for the caller's replay check.
func (c *OIDCClient) VerifyLogoutToken(ctx context.Context, raw string, now time.Time) (*LogoutToken, error) {
	if _, _, err := c.ready(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	p := c.provider
	c.mu.Unlock()
	// A logout token need not carry exp, which the ID token check requires: it is checked below when present.
	v := p.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, SkipExpiryCheck: true})
	tok, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("logout token: %w", err)
	}
	var cl struct {
		SID    string                     `json:"sid"`
		JTI    string                     `json:"jti"`
		Nonce  *json.RawMessage           `json:"nonce"`
		Events map[string]json.RawMessage `json:"events"`
		IAT    *float64                   `json:"iat"`
		EXP    *float64                   `json:"exp"`
	}
	if err := tok.Claims(&cl); err != nil {
		return nil, fmt.Errorf("logout token claims: %w", err)
	}
	ev, ok := cl.Events[backchannelLogoutEvent]
	var evObj map[string]json.RawMessage
	if !ok || json.Unmarshal(ev, &evObj) != nil || evObj == nil {
		return nil, errors.New("logout token: no back-channel logout event")
	}
	if cl.Nonce != nil {
		return nil, errors.New("logout token: a nonce is present")
	}
	if tok.Subject == "" && cl.SID == "" {
		return nil, errors.New("logout token: neither sub nor sid")
	}
	if cl.JTI == "" {
		return nil, errors.New("logout token: no jti")
	}
	if cl.IAT == nil {
		return nil, errors.New("logout token: no iat")
	}
	iat := time.Unix(int64(*cl.IAT), 0)
	if d := now.Sub(iat); d > logoutTokenMaxAge || d < -logoutTokenMaxAge {
		return nil, fmt.Errorf("logout token: iat %s is not within %s of now", iat.UTC().Format(time.RFC3339), logoutTokenMaxAge)
	}
	if cl.EXP != nil && !now.Before(time.Unix(int64(*cl.EXP), 0)) {
		return nil, errors.New("logout token: expired")
	}
	return &LogoutToken{Issuer: tok.Issuer, Subject: tok.Subject, SessionID: cl.SID, JTI: cl.JTI, IssuedAt: iat}, nil
}
