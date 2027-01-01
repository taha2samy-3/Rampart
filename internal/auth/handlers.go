package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"rampart/internal/clientip"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
	"rampart/internal/telemetry"

	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"
)

// TenantLookup resolves tenants by slug or id. Tenant rows are global (no RLS).
type TenantLookup interface {
	GetTenantBySlug(ctx context.Context, slug string) (*domain.Tenant, error)
	GetTenant(ctx context.Context, id uuid.UUID) (*domain.Tenant, error)
}

// IdPStore resolves dynamic IdentityProvider resources (D8, D27, D64).
type IdPStore interface {
	GetIdentityProvider(ctx context.Context, tenantID *uuid.UUID, name string) (*domain.IdentityProvider, error)
	ListIdentityProviders(ctx context.Context, tenantID *uuid.UUID) ([]domain.IdentityProvider, error)
}

// HandlerDeps are the collaborators of the browser-facing auth endpoints.
type HandlerDeps struct {
	OIDC     *OIDCClient // nil: no sign-in method configured
	Sessions *SessionManager
	Identity IdentityStore
	Tenants  TenantLookup
	IdPs     IdPStore
	Authn    *Authenticator
	Policy   RolePolicy

	// Local sign-in (break-glass, D3). LocalLoginEnabled is decided by the caller: a bootstrap admin
	// exists and either no identity provider is configured or keepEnabled is set.
	LocalLoginEnabled bool
	Local             LocalAdminStore
	Audit             AuditStore
	// Revoker ends sessions an identity provider ends (SAML Single Logout, OIDC Back-Channel Logout, D199). It works
	// across tenants; without it those requests are refused.
	Revoker SessionRevoker
	// SCIM says who an identity provider switched off, and the groups it pushed (D235). Without it nobody signs in with a provider that
	// has provisioning.scim.
	SCIM         SCIMStore
	LocalLimiter *RateLimiter // default: 10 attempts per client address per minute

	DeviceAuth *DeviceAuthManager

	// PublicURL is server.publicUrl. SAML builds its entity id, metadata and ACS addresses from it, never from the
	// request's Host header (D172).
	PublicURL string
	// SAMLReplay records accepted SAML assertion ids (docs/14 section 5); without it SAML sign-in is refused.
	SAMLReplay SAMLReplayStore
	// MetadataClient fetches SAML IdP metadata by URL; nil uses SSRF-guarded NewIdPHTTPClient.
	MetadataClient *http.Client
	// IdPHTTPClient overrides outbound HTTP for OIDC IdP clients (tests/private deployments); nil uses SSRF-guarded NewIdPHTTPClient.
	IdPHTTPClient *http.Client
	// IdPSSRFAllowlist permits platform-approved private/on-prem destinations (never metadata/link-local/unspecified) to the providers that a
	// platform admin wrote (ClusterIdentityProvider). A tenant's own provider reaches public addresses only.
	IdPSSRFAllowlist *domain.PlatformSSRFAllowlist
	// OpenIdPSecrets opens the secrets the operator sealed for an identity provider (D198). Without it, a provider
	// with sealed secrets cannot be used.
	OpenIdPSecrets IdPSecretOpener

	Product string
	Version string
	Logger  *slog.Logger
}

// Handlers serves /auth/*, /api/v1/ui-config and /api/v1/me* (doc 11, doc 13 section 3, doc 14 section 2).
type Handlers struct {
	HandlerDeps
	oidcMu    sync.RWMutex
	oidcPool  map[string]*OIDCClient
	oidcGroup singleflight.Group
}

// NewHandlers applies defaults.
func NewHandlers(d HandlerDeps) *Handlers {
	if d.Product == "" {
		d.Product = "Rampart"
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.LocalLimiter == nil {
		d.LocalLimiter = NewRateLimiter(10, time.Minute)
	}
	if d.DeviceAuth == nil && d.Authn != nil {
		d.DeviceAuth = NewDeviceAuthManager(d.Authn.store)
	}
	if d.IdPs != nil {
		d.IdPs = openingIdPStore{inner: d.IdPs, open: d.OpenIdPSecrets}
	}
	return &Handlers{
		HandlerDeps: d,
		oidcPool:    make(map[string]*OIDCClient),
	}
}

// getOrInitOIDCClient returns a cached OIDCClient or safely discovers and constructs one.
// Caches per IdP configuration with automatic invalidation on secret rotation / update (D8, D27).
// Concurrency is coalesced with singleflight to avoid duplicate discovery stampedes.
func (h *Handlers) getOrInitOIDCClient(idpObj *domain.IdentityProvider, redirectURL string) *OIDCClient {
	secretHash := sha256.Sum256([]byte(idpObj.Spec.OIDC.ClientSecret))
	cacheKey := fmt.Sprintf("%s|%s|%s|%s|%x|%d",
		idpObj.Name,
		idpObj.Spec.OIDC.Issuer,
		idpObj.Spec.OIDC.ClientID,
		redirectURL,
		secretHash[:8],
		idpObj.UpdatedAt.UnixNano(),
	)

	h.oidcMu.RLock()
	client, ok := h.oidcPool[cacheKey]
	h.oidcMu.RUnlock()
	if ok {
		return client
	}

	v, _, _ := h.oidcGroup.Do(cacheKey, func() (any, error) {
		h.oidcMu.RLock()
		if c, exists := h.oidcPool[cacheKey]; exists {
			h.oidcMu.RUnlock()
			return c, nil
		}
		h.oidcMu.RUnlock()

		groupsClaim := idpObj.Spec.OIDC.Claims.Groups
		oidcHTTP := h.IdPHTTPClient
		if oidcHTTP == nil {
			oidcHTTP = h.idpClient(idpObj, idpObj.Spec.OIDC.Issuer)
		}
		newClient := NewOIDCClient(OIDCConfig{
			Issuer:               idpObj.Spec.OIDC.Issuer,
			ClientID:             idpObj.Spec.OIDC.ClientID,
			ClientSecret:         idpObj.Spec.OIDC.ClientSecret,
			RedirectURL:          redirectURL,
			Scopes:               idpObj.Spec.OIDC.Scopes,
			GroupsClaim:          groupsClaim,
			RequireEmailVerified: idpObj.Spec.OIDC.EmailMustBeVerified(),
			EmailClaim:           idpObj.Spec.OIDC.Claims.Email,
			NameClaim:            idpObj.Spec.OIDC.Claims.Name,
			AcrValues:            idpObj.Spec.OIDC.AcrValues,
			HTTPClient:           oidcHTTP,
		})

		h.oidcMu.Lock()
		// Drop this IdP's other cached entries (an older secret/UpdatedAt) so a rotation doesn't
		// leak one stale *OIDCClient per rotation for the life of the process.
		prefix := idpObj.Name + "|"
		for k := range h.oidcPool {
			if k != cacheKey && strings.HasPrefix(k, prefix) {
				delete(h.oidcPool, k)
			}
		}
		h.oidcPool[cacheKey] = newClient
		h.oidcMu.Unlock()
		return newClient, nil
	})

	return v.(*OIDCClient)
}

// RegisterRoutes mounts the routes. The IdP segment is part of the path (doc 11); only "default" exists in Phase 1.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/ui-config", h.uiConfig)
	mux.HandleFunc("GET /auth/login", h.login)
	mux.HandleFunc("GET /auth/oidc/{idp}/callback", h.callback)
	mux.HandleFunc("GET /auth/saml/{idp}/metadata", h.samlMetadata)
	mux.HandleFunc("POST /auth/saml/{idp}/acs", h.samlACS)
	mux.HandleFunc("GET /auth/saml/{idp}/slo", h.samlSLO)
	mux.HandleFunc("POST /auth/saml/{idp}/slo", h.samlSLO)
	mux.HandleFunc("POST /auth/oidc/{idp}/backchannel-logout", h.oidcBackchannelLogout)
	mux.HandleFunc("POST /auth/local/login", h.localLogin)
	mux.HandleFunc("GET /auth/session", h.session)
	mux.HandleFunc("POST /auth/logout", h.logout)
	mux.HandleFunc("POST /auth/tenant", h.switchTenant)
	mux.HandleFunc("GET /api/v1/me", h.me)
	mux.HandleFunc("GET /api/v1/me/tenants", h.meTenants)
	mux.HandleFunc("GET /api/v1/me/permissions", h.mePermissions)

	// RFC 8628 OAuth 2.0 Device Authorization Grant (Phase 2, D8, D54)
	mux.HandleFunc("POST /auth/device/code", h.deviceCode)
	mux.HandleFunc("GET /auth/device", h.devicePage)
	mux.HandleFunc("POST /auth/device/verify", h.deviceVerify)
	mux.HandleFunc("POST /auth/device/token", h.deviceToken)
}

const problemBase = "https://rampart.aspm.dev/problems/"

func problem(w http.ResponseWriter, r *http.Request, status int, typ, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = httpjson.Encode(w, map[string]any{
		"type": problemBase + typ, "title": title, "status": status, "detail": detail,
		"request_id": telemetry.RequestID(r.Context()),
	})
}

// internalProblem answers 500 and keeps the reason for the log: it can hold addresses and names of the database (D278).
func (h *Handlers) internalProblem(w http.ResponseWriter, r *http.Request, title string, err error) {
	h.Logger.Error("request failed", "path", r.URL.Path, "title", title, "err", err, "request_id", telemetry.RequestID(r.Context()))
	problem(w, r, http.StatusInternalServerError, "internal", title, "Try again. The reason is in the server's log.")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = httpjson.Encode(w, v)
}

// uiConfig is public and cacheable (doc 13 section 2): the bundle is identical in every environment.
func (h *Handlers) uiConfig(w http.ResponseWriter, r *http.Request) {
	methods := []map[string]string{}
	if h.OIDC != nil && h.Sessions != nil {
		methods = append(methods, map[string]string{"id": "default", "name": "Single sign-on", "type": "oidc"})
	}
	if h.LocalLoginEnabled && h.Sessions != nil && h.Local != nil {
		methods = append(methods, map[string]string{"id": "local", "name": "Username and password", "type": "password"})
	}
	if h.IdPs != nil && h.Sessions != nil {
		var tenantID *uuid.UUID
		tenantSlug := r.URL.Query().Get("tenant")
		if tenantSlug != "" && h.Tenants != nil {
			if t, err := h.Tenants.GetTenantBySlug(r.Context(), tenantSlug); err == nil && t != nil {
				tenantID = &t.ID
			}
		}
		if idps, err := h.IdPs.ListIdentityProviders(r.Context(), tenantID); err == nil {
			for _, idp := range idps {
				if idp.TenantID == nil && tenantSlug != "" && !idp.IsTenantAllowed(tenantSlug) {
					continue
				}
				if idp.Name == "default" && h.OIDC != nil {
					continue
				}
				name := idp.DisplayName
				if name == "" {
					name = idp.Name
				}
				methods = append(methods, map[string]string{
					"id":   idp.Name,
					"name": name,
					"type": string(idp.Type),
				})
			}
		}
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, map[string]any{
		"product": h.Product, "version": h.Version, "features": []string{},
		"login":  map[string]any{"methods": methods},
		"locale": map[string]string{"default": "en"}, "supportUrl": "",
	})
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// login starts the authorization code flow with PKCE (doc 14 section 2, step 1).
func (h *Handlers) login(w http.ResponseWriter, r *http.Request) {
	if h.Sessions == nil {
		problem(w, r, http.StatusServiceUnavailable, "upstream-unavailable", "No sign-in method is configured",
			"Set auth.oidc.* or configure an IdentityProvider, and set auth.session.keyFile, then restart.")
		return
	}
	idp := r.URL.Query().Get("idp")
	if idp == "" {
		idp = "default"
	}
	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		tenant = "default"
	}

	var oidcClient *OIDCClient
	if idp == "default" && h.OIDC != nil {
		oidcClient = h.OIDC
	} else if h.IdPs != nil {
		var tenantID *uuid.UUID
		if h.Tenants != nil {
			if t, err := h.Tenants.GetTenantBySlug(r.Context(), tenant); err == nil && t != nil {
				tenantID = &t.ID
			}
		}
		idpObj, err := h.IdPs.GetIdentityProvider(r.Context(), tenantID, idp)
		if err != nil || idpObj == nil {
			problem(w, r, http.StatusNotFound, "not-found", "Unknown sign-in method", "")
			return
		}
		if idpObj.TenantID == nil && tenant != "" && !idpObj.IsTenantAllowed(tenant) {
			problem(w, r, http.StatusForbidden, "forbidden", "Tenant not permitted to use this identity provider", "")
			return
		}
		if idpObj.Type == domain.IdPSAML {
			h.samlLogin(w, r, idpObj, idp, tenant)
			return
		}
		if idpObj.Type != "oidc" && idpObj.Type != "" {
			problem(w, r, http.StatusNotImplemented, "not-implemented", "Identity provider type not supported", "")
			return
		}
		if idpObj.Spec.OIDC == nil || idpObj.Spec.OIDC.Issuer == "" {
			problem(w, r, http.StatusBadRequest, "bad-request", "Identity provider OIDC configuration is incomplete", "")
			return
		}
		base := h.canonicalBaseURL(r)
		if base == "" {
			problem(w, r, http.StatusBadRequest, "validation", "Cannot determine server base URL", "Configure server.publicUrl.")
			return
		}
		redirectURL := base + "/auth/oidc/" + url.PathEscape(idp) + "/callback"
		oidcClient = h.getOrInitOIDCClient(idpObj, redirectURL)
	} else {
		problem(w, r, http.StatusNotFound, "not-found", "Unknown sign-in method", "")
		return
	}

	state, err1 := randomToken()
	nonce, err2 := randomToken()
	verifier, err3 := randomToken()
	if err := errors.Join(err1, err2, err3); err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot start sign-in", "")
		return
	}
	authURL, err := oidcClient.AuthCodeURL(r.Context(), state, nonce, verifier)
	if err != nil {
		h.Logger.Error("oidc login", "err", err)
		problem(w, r, http.StatusBadGateway, "upstream-unavailable", "The identity provider is not reachable",
			"Try again in a moment. If it persists, check the issuer URL.")
		return
	}
	st := loginState{
		State: state, Nonce: nonce, Verifier: verifier, Tenant: tenant,
		ReturnTo: SafeReturnTo(r.URL.Query().Get("return_to")), Expires: h.Sessions.now().Add(10 * 60e9),
		IdP: idp,
	}
	if err := h.Sessions.setLoginState(w, st); err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot start sign-in", "")
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

// loginError sends the browser back to the SPA login screen with a short code it can explain.
func loginError(w http.ResponseWriter, r *http.Request, code string) {
	loginErrorFor(w, r, "oidc", code)
}

// loginErrorFor is loginError for a given sign-in method, which the login metric records.
func loginErrorFor(w http.ResponseWriter, r *http.Request, method, code string) {
	telemetry.RecordLogin(r.Context(), method, "failure")
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}

func (h *Handlers) callback(w http.ResponseWriter, r *http.Request) {
	if h.Sessions == nil {
		http.NotFound(w, r)
		return
	}
	idpParam := r.PathValue("idp")
	if idpParam == "" {
		idpParam = "default"
	}
	st, err := h.Sessions.takeLoginState(w, r)
	q := r.URL.Query()
	if err != nil || q.Get("state") == "" || q.Get("state") != st.State {
		loginError(w, r, "invalid_state")
		return
	}
	if q.Get("error") != "" {
		loginError(w, r, "idp_error")
		return
	}
	if st.IdP != "" && st.IdP != idpParam {
		loginError(w, r, "invalid_state")
		return
	}

	var oidcClient *OIDCClient
	var idpObj *domain.IdentityProvider

	if idpParam == "default" && h.OIDC != nil {
		oidcClient = h.OIDC
	} else if h.IdPs != nil {
		var tenantID *uuid.UUID
		if h.Tenants != nil {
			if t, err := h.Tenants.GetTenantBySlug(r.Context(), st.Tenant); err == nil && t != nil {
				tenantID = &t.ID
			}
		}
		var err error
		idpObj, err = h.IdPs.GetIdentityProvider(r.Context(), tenantID, idpParam)
		if err != nil || idpObj == nil {
			loginError(w, r, "idp_not_found")
			return
		}
		if idpObj.TenantID == nil && st.Tenant != "" && !idpObj.IsTenantAllowed(st.Tenant) { // as at the login: it may have changed since
			loginError(w, r, "no_access")
			return
		}
		base := h.canonicalBaseURL(r)
		if base == "" {
			loginError(w, r, "invalid_host")
			return
		}
		redirectURL := base + "/auth/oidc/" + url.PathEscape(idpParam) + "/callback"
		oidcClient = h.getOrInitOIDCClient(idpObj, redirectURL)
	} else {
		http.NotFound(w, r)
		return
	}

	claims, err := oidcClient.Exchange(r.Context(), q.Get("code"), st.Verifier, st.Nonce)
	if err != nil {
		h.Logger.Warn("oidc callback", "err", sanitizeTokenExchangeError(err))
		if errors.Is(err, ErrEmailUnverified) {
			loginError(w, r, "email_unverified")
			return
		}
		if errors.Is(err, ErrAcrNotMet) {
			loginError(w, r, "acr_not_met")
			return
		}
		loginError(w, r, "idp_error")
		return
	}

	h.finishLogin(w, r, "oidc", idpObj, *claims, st.Tenant, st.ReturnTo)
}

func (h *Handlers) principal(w http.ResponseWriter, r *http.Request) (*ContextUser, bool) {
	u, err := h.Authn.AuthenticateRequest(r)
	if errors.Is(err, ErrCSRF) {
		problem(w, r, http.StatusForbidden, "forbidden", "Missing or invalid CSRF token", "Reload the page and try again.")
		return nil, false
	}
	if err != nil || u == nil {
		problem(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required", "Sign in to continue.")
		return nil, false
	}
	return u, true
}

func (h *Handlers) tenantOf(ctx context.Context, id uuid.UUID) map[string]string {
	t, err := h.Tenants.GetTenant(ctx, id)
	if err != nil || t == nil {
		return map[string]string{"id": id.String()}
	}
	return map[string]string{"id": t.ID.String(), "slug": t.Slug, "name": t.DisplayName}
}

// session returns the signed-in person, their tenant and the CSRF token (doc 13 section 3).
func (h *Handlers) session(w http.ResponseWriter, r *http.Request) {
	if h.Sessions == nil {
		problem(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required", "Sign in to continue.")
		return
	}
	p, err := h.Sessions.Principal(r)
	if err != nil {
		problem(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required", "Sign in to continue.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":      map[string]string{"id": p.Session.UserID.String(), "email": p.Email, "name": p.Name},
		"tenant":    h.tenantOf(r.Context(), p.Session.TenantID),
		"csrfToken": h.Sessions.CSRFToken(p.Session.ID),
		"expiresAt": p.Session.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
	})
}

func (h *Handlers) logout(w http.ResponseWriter, r *http.Request) {
	if h.Sessions == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if p, err := h.Sessions.Principal(r); err == nil {
		if !h.Sessions.CheckCSRF(r, p.Session.ID) {
			problem(w, r, http.StatusForbidden, "forbidden", "Missing or invalid CSRF token", "Reload the page and try again.")
			return
		}
		// Where the identity provider's own logout goes (D199) is worked out before the session is deleted; the
		// session ends here whatever the provider does.
		next := h.federatedLogout(w, r, p)
		_ = h.Sessions.Delete(r.Context(), p.Session)
		h.Sessions.ClearCookie(w)
		if next != "" {
			writeJSON(w, http.StatusOK, map[string]string{"redirectTo": next})
			return
		}
	}
	h.Sessions.ClearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// switchTenant moves the session to another tenant the person belongs to and rotates the session id (D8).
func (h *Handlers) switchTenant(w http.ResponseWriter, r *http.Request) {
	u, ok := h.principal(w, r)
	if !ok {
		return
	}
	if u.SessionID == uuid.Nil {
		problem(w, r, http.StatusForbidden, "forbidden", "Only browser sessions can switch tenant", "")
		return
	}
	var body struct {
		Tenant string `json:"tenant"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || body.Tenant == "" {
		problem(w, r, http.StatusBadRequest, "validation", "A tenant slug is required", "")
		return
	}
	tenant, err := h.Tenants.GetTenantBySlug(r.Context(), body.Tenant)
	if err != nil || tenant == nil {
		problem(w, r, http.StatusNotFound, "not-found", "Tenant not found", "")
		return
	}
	if _, member, err := h.Identity.GetMemberRole(r.Context(), tenant.ID, u.UserID); err != nil || !member {
		problem(w, r, http.StatusForbidden, "forbidden", "You are not a member of that tenant", "")
		return
	}
	// The new session keeps the identity provider link, so the provider can still end it and logout still reaches
	// the provider (D199). It keeps the groups too: only people of a server-wide provider can switch (D212), and that
	// provider's groups mean the same in every tenant. Enforce D212 here rather than trusting the comment.
	p, err := h.Sessions.Principal(r)
	if err != nil || p.Session.ID != u.SessionID {
		problem(w, r, http.StatusUnauthorized, "unauthorized", "The session ended", "Sign in again.")
		return
	}
	groups := p.Session.Groups
	if p.Session.IdP.Name != "" {
		if h.IdPs == nil {
			problem(w, r, http.StatusForbidden, "forbidden", "Cannot verify session identity provider scope", "")
			return
		}
		idpObj, ierr := h.IdPs.GetIdentityProvider(r.Context(), nil, p.Session.IdP.Name)
		if ierr != nil || idpObj == nil || idpObj.TenantID != nil || (p.Session.IdP.ID != uuid.Nil && idpObj.ID != p.Session.IdP.ID) {
			// A tenant-scoped provider's groups must never carry into another tenant (D212),
			// even if the tenant named its provider "default".
			problem(w, r, http.StatusForbidden, "forbidden", "Sessions from a tenant-scoped identity provider cannot switch tenant", "")
			return
		}
		if !idpObj.IsTenantAllowed(tenant.Slug) { // as at the sign-in: allowedTenants says where its sessions may be (D276)
			problem(w, r, http.StatusForbidden, "forbidden", "Your identity provider is not allowed for that tenant", "")
			return
		}
	}
	idToken, _ := h.Sessions.OpenIDToken(p.Session)
	// The session keeps its end and its idle timeout: changing tenant is not a sign-in, so it gives no more time (D227).
	limits := SessionLimits{Idle: p.Session.Idle, Absolute: p.Session.ExpiresAt.Sub(h.Sessions.now())}
	value, rec, err := h.Sessions.CreateFederated(r.Context(), tenant.ID, u.UserID, p.Session.IdP, idToken, groups, limits)
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot switch tenant", "")
		return
	}
	_ = h.Sessions.Delete(r.Context(), SessionRecord{ID: u.SessionID, TenantID: u.TenantID})
	h.Sessions.SetCookie(w, value, rec.ExpiresAt)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) me(w http.ResponseWriter, r *http.Request) {
	u, ok := h.principal(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":   map[string]string{"id": u.UserID.String(), "email": u.Email, "name": u.Name, "subject": u.Subject},
		"tenant": h.tenantOf(r.Context(), u.TenantID), "role": u.Role,
	})
}

func (h *Handlers) meTenants(w http.ResponseWriter, r *http.Request) {
	u, ok := h.principal(w, r)
	if !ok {
		return
	}
	out := []TenantRef{}
	if u.UserID != uuid.Nil {
		list, err := h.Identity.ListUserTenants(r.Context(), u.UserID)
		if err != nil {
			problem(w, r, http.StatusInternalServerError, "internal", "Cannot list tenants", "")
			return
		}
		out = list
	} else if t, err := h.Tenants.GetTenant(r.Context(), u.TenantID); err == nil && t != nil { // API token: its own tenant only
		out = append(out, TenantRef{ID: t.ID, Slug: t.Slug, Name: t.DisplayName})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handlers) mePermissions(w http.ResponseWriter, r *http.Request) {
	u, ok := h.principal(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"role": u.Role, "scopes": u.Scopes, "permissions": u.Role.Permissions().Names()})
}

func (h *Handlers) audit(r *http.Request, tenantID uuid.UUID, actor, action string, detail map[string]any) {
	h.auditAs(r, tenantID, actor, action, "session", "local", detail)
}

func (h *Handlers) auditAs(r *http.Request, tenantID uuid.UUID, actor, action, resourceType, resourceID string, detail map[string]any) {
	if h.Audit == nil {
		return
	}
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	err := h.Audit.RecordAudit(r.Context(), AuditEvent{
		TenantID: tenantID, Actor: actor, Action: action, ResourceType: resourceType, ResourceID: resourceID,
		Detail: detail, IP: clientip.Of(r), UserAgent: ua, RequestID: telemetry.RequestID(r.Context()),
	})
	if err != nil {
		h.Logger.Error("audit write failed", "action", action, "err", err)
	}
}

// localLogin is the break-glass sign-in (D3, doc 14 section 1). It is deliberately narrow: JSON only
// (a cross-site form cannot send it), a request-size cap, a per-address rate limit, a per-account
// lockout stored in the database, identical answers for an unknown user and a wrong password, equal
// work in both cases, and an audit record for every attempt.
func (h *Handlers) localLogin(w http.ResponseWriter, r *http.Request) {
	if !h.LocalLoginEnabled || h.Sessions == nil || h.Local == nil {
		problem(w, r, http.StatusForbidden, "forbidden", "Local sign-in is turned off",
			"Sign in with single sign-on, or ask an administrator to enable the local administrator.")
		return
	}
	if mt := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]); mt != "application/json" {
		problem(w, r, http.StatusUnsupportedMediaType, "validation", "Send the sign-in as JSON", "")
		return
	}
	if ok, wait := h.LocalLimiter.Allow(clientip.Of(r)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		telemetry.RecordLogin(r.Context(), "local", "rate_limited")
		problem(w, r, http.StatusTooManyRequests, "rate-limited", "Too many sign-in attempts", "Wait a minute and try again.")
		return
	}
	var body struct {
		Tenant   string `json:"tenant"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil ||
		body.Username == "" || body.Password == "" || len(body.Username) > 100 || len(body.Password) > 1024 {
		problem(w, r, http.StatusBadRequest, "validation", "A username and a password are required", "")
		return
	}
	if body.Tenant == "" {
		body.Tenant = "default"
	}
	invalid := func() {
		telemetry.RecordLogin(r.Context(), "local", "failure")
		problem(w, r, http.StatusUnauthorized, "unauthorized", "Wrong username or password", "Check them and try again.")
	}

	tenant, err := h.Tenants.GetTenantBySlug(r.Context(), body.Tenant)
	var admin *LocalAdmin
	if err == nil && tenant != nil {
		admin, err = h.Local.GetLocalAdmin(r.Context(), tenant.ID, body.Username)
	}
	if err != nil || tenant == nil || admin == nil {
		VerifyPassword(body.Password, dummyHash) // same work as a real check
		if tenant != nil {
			h.audit(r, tenant.ID, "anonymous", "local_login_failed", map[string]any{"reason": "unknown_user", "username": truncate(body.Username, 64)})
		}
		invalid()
		return
	}
	actor := "local:" + admin.Username
	now := h.Sessions.now()
	if admin.LockedUntil != nil && now.Before(*admin.LockedUntil) {
		w.Header().Set("Retry-After", strconv.Itoa(int(admin.LockedUntil.Sub(now).Seconds())+1))
		h.audit(r, tenant.ID, actor, "local_login_locked", map[string]any{"until": admin.LockedUntil.UTC().Format(time.RFC3339)})
		telemetry.RecordLogin(r.Context(), "local", "locked")
		problem(w, r, http.StatusTooManyRequests, "rate-limited", "This account is locked after too many wrong passwords",
			"Try again in "+strconv.Itoa(int(admin.LockedUntil.Sub(now).Minutes())+1)+" minutes, or reset the password with the CLI.")
		return
	}

	ok := VerifyPassword(body.Password, admin.PasswordHash)
	lockedUntil, rerr := h.Local.RecordLocalLogin(r.Context(), tenant.ID, admin.ID, ok, now, maxFailedAttempts, lockDuration)
	if rerr != nil {
		h.Logger.Error("recording local login", "err", rerr)
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot sign in right now", "")
		return
	}
	if !ok {
		h.audit(r, tenant.ID, actor, "local_login_failed", map[string]any{"reason": "wrong_password"})
		if lockedUntil != nil {
			h.audit(r, tenant.ID, actor, "local_login_locked", map[string]any{"until": lockedUntil.UTC().Format(time.RFC3339), "reason": "too_many_failures"})
			h.Logger.Warn("local administrator locked after repeated wrong passwords", "username", admin.Username, "tenant", body.Tenant)
		}
		invalid()
		return
	}
	// The person must still belong to the tenant: removing the membership disables the account too.
	if _, member, merr := h.Identity.GetMemberRole(r.Context(), tenant.ID, admin.UserID); merr != nil || !member {
		h.audit(r, tenant.ID, actor, "local_login_failed", map[string]any{"reason": "not_a_member"})
		invalid()
		return
	}
	value, rec, err := h.Sessions.Create(r.Context(), tenant.ID, admin.UserID)
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot sign in right now", "")
		return
	}
	h.Sessions.SetCookie(w, value, rec.ExpiresAt)
	h.audit(r, tenant.ID, actor, "local_login_success", nil)
	telemetry.RecordLogin(r.Context(), "local", "success")
	// Break-glass use must be noticed (doc 14 section 1: alerting on use).
	h.Logger.Warn("break-glass sign-in: the local administrator signed in", "username", admin.Username, "tenant", body.Tenant, "ip", clientip.Of(r))
	w.WriteHeader(http.StatusNoContent)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := n
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func (h *Handlers) canonicalBaseURL(r *http.Request) string {
	if raw := strings.TrimRight(strings.TrimSpace(h.PublicURL), "/"); raw != "" {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			u.RawQuery, u.Fragment = "", ""
			return strings.TrimRight(u.String(), "/")
		}
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	// Never trust X-Forwarded-Host when server.publicUrl is unset, and reject malformed host values.
	if host == "" || strings.ContainsAny(host, " \t\r\n/@\\") {
		return ""
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func (h *Handlers) deviceCode(w http.ResponseWriter, r *http.Request) {
	if h.DeviceAuth == nil {
		problem(w, r, http.StatusNotImplemented, "unsupported", "Device authorization is not configured", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	clientID := r.FormValue("client_id")
	scope := r.FormValue("scope")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			ClientID string `json:"client_id"`
			Scope    string `json:"scope"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.ClientID != "" {
			clientID = body.ClientID
		}
		if body.Scope != "" {
			scope = body.Scope
		}
	}
	baseURL := h.canonicalBaseURL(r)
	if baseURL == "" {
		problem(w, r, http.StatusBadRequest, "validation", "Cannot determine server base URL", "Configure server.publicUrl.")
		return
	}
	res, err := h.DeviceAuth.CreateDeviceCode(truncate(clientID, 128), truncate(scope, 256), baseURL)
	if err != nil {
		if errors.Is(err, ErrTooManyRequests) {
			w.Header().Set("Retry-After", "60")
			problem(w, r, http.StatusTooManyRequests, "rate-limited", "Too many pending device authorizations", "Try again shortly.")
			return
		}
		h.internalProblem(w, r, "Failed to create device code", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handlers) currentUser(r *http.Request) (*ContextUser, error) {
	if u, ok := FromContext(r.Context()); ok && u != nil {
		return u, nil
	}
	if h.Authn != nil {
		u, err := h.Authn.AuthenticateRequest(r)
		if err != nil {
			return nil, err
		}
		return u, nil
	}
	if h.Sessions != nil {
		p, err := h.Sessions.Principal(r)
		if err != nil {
			return nil, err
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if !h.Sessions.CheckCSRF(r, p.Session.ID) {
				return nil, ErrCSRF
			}
		}
		return &ContextUser{
			UserID:   p.Session.UserID,
			Email:    p.Email,
			Name:     p.Name,
			TenantID: p.Session.TenantID,
			Role:     p.Role,
		}, nil
	}
	return nil, ErrUnauthorized
}

func (h *Handlers) devicePage(w http.ResponseWriter, r *http.Request) {
	user, err := h.currentUser(r)
	if err != nil || user == nil {
		loginURL := "/auth/login?return_to=" + url.QueryEscape(r.URL.RequestURI())
		http.Redirect(w, r, loginURL, http.StatusFound)
		return
	}

	var csrfToken string
	if h.Sessions != nil {
		if p, err := h.Sessions.Principal(r); err == nil && p != nil {
			csrfToken = h.Sessions.CSRFToken(p.Session.ID)
		}
	}

	// The user_code is reflected into the page from an untrusted query parameter (a link the CLI prints or a
	// QR code), so it is rendered through html/template, not fmt.Fprintf: a raw %s here let `user_code` break out
	// of the value="" attribute and inject script into a signed-in victim's session (reflected XSS, D63). The
	// code is also pre-filtered to its own alphabet, as defense in depth.
	userCode := sanitizeUserCodeForDisplay(r.URL.Query().Get("user_code"))
	data := devicePageData{Email: user.Email, UserCode: userCode, CSRFToken: csrfToken, Role: string(user.Role)}
	if h.Tenants != nil && user.TenantID != uuid.Nil {
		tm := h.tenantOf(r.Context(), user.TenantID)
		if tm["name"] != "" {
			data.Tenant = tm["name"]
		} else {
			data.Tenant = tm["slug"]
		}
	}
	if h.DeviceAuth != nil && userCode != "" {
		if req, ok := h.DeviceAuth.LookupPending(userCode); ok {
			data.HasRequest = true
			data.ClientID = req.ClientID
			if data.ClientID == "" {
				data.ClientID = "(unspecified client)"
			}
			data.Scopes = strings.Join(requestedScopes(req.Scope), ", ")
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	_ = devicePageTmpl.Execute(w, data)
}

// devicePageData is what devicePageTmpl renders; html/template escapes all fields for their HTML context.
type devicePageData struct {
	Email      string
	UserCode   string
	CSRFToken  string
	Tenant     string
	Role       string
	HasRequest bool
	ClientID   string
	Scopes     string
}

var devicePageTmpl = template.Must(template.New("device").Parse(`<!DOCTYPE html>
<html>
<head><title>Authorize Rampart CLI</title>
<style>
body { font-family: sans-serif; max-width: 480px; margin: 40px auto; padding: 20px; line-height: 1.5; }
.details { background: #f5f5f5; border: 1px solid #ddd; border-radius: 4px; padding: 12px; margin: 12px 0; font-size: 14px; }
.warn { color: #8a4b00; font-size: 13px; margin: 8px 0 12px; }
input[type="text"] { width: 100%; padding: 10px; font-size: 18px; margin: 10px 0; text-transform: uppercase; font-family: monospace; letter-spacing: 2px; box-sizing: border-box; }
.actions { display: flex; gap: 8px; }
button { background: #0066cc; color: #fff; border: 0; padding: 12px 24px; font-size: 16px; border-radius: 4px; cursor: pointer; flex: 1; }
button.deny { background: #666; }
</style>
</head>
<body>
<h2>Authorize Device</h2>
<p>Signed in as <strong>{{.Email}}</strong>{{if .Tenant}} in tenant <strong>{{.Tenant}}</strong>{{end}} (role: <strong>{{.Role}}</strong>).</p>
{{if .HasRequest}}
<div class="details">
<div><strong>Client:</strong> {{.ClientID}}</div>
<div><strong>Requested scopes:</strong> {{.Scopes}}</div>
</div>
{{end}}
<p class="warn">Approving grants a 30-day token carrying your full <strong>{{.Role}}</strong> role. Only approve a code you started yourself.</p>
<form method="POST" action="/auth/device/verify">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}" />
<label for="user_code">Enter user code:</label>
<input type="text" id="user_code" name="user_code" value="{{.UserCode}}" required autofocus placeholder="XXXX-XXXX" />
<div class="actions">
<button type="submit" name="action" value="approve">Authorize</button>
<button type="submit" name="action" value="deny" class="deny">Deny</button>
</div>
</form>
</body>
</html>`))

// sanitizeUserCodeForDisplay keeps only the device user-code alphabet (D54's generateUserCode: 8 characters of
// BCDFGHJKLMNPQRSTVWXZ23456789, upper-cased, plus the separating '-'), capped at 9 characters, so what reaches
// the template is always shaped like a real user code even before html/template escapes it.
func sanitizeUserCodeForDisplay(raw string) string {
	raw = strings.ToUpper(raw)
	var b strings.Builder
	for _, r := range raw {
		if b.Len() >= 9 {
			break
		}
		if r == '-' || strings.ContainsRune(userCodeAlphabet, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (h *Handlers) deviceVerify(w http.ResponseWriter, r *http.Request) {
	if h.DeviceAuth == nil {
		problem(w, r, http.StatusNotImplemented, "unsupported", "Device authorization is not configured", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10) // 16 KB max form size
	user, err := h.currentUser(r)
	if errors.Is(err, ErrCSRF) {
		problem(w, r, http.StatusForbidden, "forbidden", "Missing or invalid CSRF token", "Reload the page and try again.")
		return
	}
	if err != nil || user == nil {
		problem(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required", "")
		return
	}

	userCode := r.FormValue("user_code")
	action := r.FormValue("action")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			UserCode string `json:"user_code"`
			Action   string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.UserCode != "" {
			userCode = body.UserCode
		}
		if body.Action != "" {
			action = body.Action
		}
	}

	if strings.EqualFold(action, "deny") {
		if err := h.DeviceAuth.DenyUserCode(userCode); err != nil {
			if errors.Is(err, ErrInvalidGrant) {
				problem(w, r, http.StatusBadRequest, "invalid_grant", "Invalid or unknown user code", "")
				return
			}
			if errors.Is(err, ErrExpiredToken) {
				problem(w, r, http.StatusBadRequest, "expired_token", "User code has expired", "")
				return
			}
			h.internalProblem(w, r, "Denial failed", err)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") || strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Authorization Denied</title></head><body><h2>Authorization Denied</h2><p>The device request was denied.</p></body></html>`)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
		return
	}

	if err := h.DeviceAuth.VerifyUserCode(r.Context(), userCode, user); err != nil {
		if errors.Is(err, ErrAccessDenied) {
			problem(w, r, http.StatusBadRequest, "access_denied", "User code has already been denied", "")
			return
		}
		if errors.Is(err, ErrInvalidGrant) {
			problem(w, r, http.StatusBadRequest, "invalid_grant", "Invalid or unknown user code", "")
			return
		}
		if errors.Is(err, ErrExpiredToken) {
			problem(w, r, http.StatusBadRequest, "expired_token", "User code has expired", "")
			return
		}
		h.internalProblem(w, r, "Verification failed", err)
		return
	}

	if strings.Contains(r.Header.Get("Accept"), "text/html") || strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Authorization Successful</title>
<style>body { font-family: sans-serif; max-width: 480px; margin: 40px auto; padding: 20px; text-align: center; line-height: 1.5; }</style>
</head>
<body>
<h2 style="color: #2e7d32;">Authorization Successful</h2>
<p>You have approved Rampart CLI. You may now close this browser window and return to your terminal.</p>
</body>
</html>`)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "approved",
		"message": "Device authorization successful. You can close this window.",
	})
}

func (h *Handlers) deviceToken(w http.ResponseWriter, r *http.Request) {
	if h.DeviceAuth == nil {
		problem(w, r, http.StatusNotImplemented, "unsupported", "Device authorization is not configured", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	grantType := r.FormValue("grant_type")
	deviceCode := r.FormValue("device_code")
	clientID := r.FormValue("client_id")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			GrantType  string `json:"grant_type"`
			DeviceCode string `json:"device_code"`
			ClientID   string `json:"client_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.GrantType != "" {
			grantType = body.GrantType
		}
		if body.DeviceCode != "" {
			deviceCode = body.DeviceCode
		}
		if body.ClientID != "" {
			clientID = body.ClientID
		}
	}

	if grantType != "" && grantType != "urn:ietf:params:oauth:grant-type:device_code" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = httpjson.Encode(w, map[string]string{
			"error":             "unsupported_grant_type",
			"error_description": "grant_type must be urn:ietf:params:oauth:grant-type:device_code",
		})
		return
	}

	res, err := h.DeviceAuth.PollToken(deviceCode, clientID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		var errCode, errDesc string
		switch {
		case errors.Is(err, ErrAuthorizationPending):
			errCode = "authorization_pending"
			errDesc = "The authorization request is still pending."
		case errors.Is(err, ErrExpiredToken):
			errCode = "expired_token"
			errDesc = "The device code has expired."
		case errors.Is(err, ErrAccessDenied):
			errCode = "access_denied"
			errDesc = "The authorization request was denied."
		default:
			errCode = "invalid_grant"
			errDesc = "Invalid device code."
		}
		_ = httpjson.Encode(w, map[string]string{
			"error":             errCode,
			"error_description": errDesc,
		})
		return
	}

	writeJSON(w, http.StatusOK, res)
}

// finishLogin is the part of a sign-in that follows a verified identity, the same for OIDC and SAML (doc 14 section 2
// step 4): who the provider's settings let in, the tenant, the person, their role and the session.
func (h *Handlers) finishLogin(w http.ResponseWriter, r *http.Request, method string, idpObj *domain.IdentityProvider, claims Claims, tenantSlug, returnTo string) {
	tenant, err := h.Tenants.GetTenantBySlug(r.Context(), tenantSlug)
	if err != nil || tenant == nil {
		loginErrorFor(w, r, method, "tenant_not_found")
		return
	}
	person := User{Issuer: claims.Issuer, Subject: claims.Subject, Email: claims.Email, Name: claims.Name}
	newMembers, idle, absolute := true, time.Duration(0), time.Duration(0)
	var sent domain.SCIMSignIn // what the provider said of the person before they came (D235)
	if idpObj != nil {         // D27, D227
		if idpObj.TenantID != nil {
			if *idpObj.TenantID != tenant.ID { // the lookup never gives one; a tenant's provider signs nobody in elsewhere
				loginErrorFor(w, r, method, "no_access")
				return
			}
			person.Tenant = tenant.ID
		}
		if idpObj.Spec.Provisioning.SCIM != nil {
			if h.SCIM == nil {
				h.Logger.Error("sign-in refused: this server cannot read who the identity provider switched off", "idp", idpObj.Name)
				loginErrorFor(w, r, method, "internal")
				return
			}
			if sent, err = h.SCIM.SCIMSignInOf(r.Context(), SCIMConnection(tenant.ID, idpObj), person.IssuerKey(), claims.Subject, claims.Email, claims.Groups); err != nil {
				h.Logger.Error("read what the identity provider sent about the person", "idp", idpObj.Name, "err", err)
				loginErrorFor(w, r, method, "internal")
				return
			}
			if sent.ID != nil && !sent.Active {
				h.Logger.Warn("sign-in refused: the identity provider switched the person off", "idp", idpObj.Name, "subject", claims.Subject)
				loginErrorFor(w, r, method, "deactivated")
				return
			}
			claims.Groups = sent.Groups
		}
		if err := idpObj.AdmitLogin(claims.Email, claims.Groups); err != nil {
			code := "no_access"
			switch {
			case errors.Is(err, domain.ErrLoginDomainUnverified):
				code = "domain_unverified"
			case errors.Is(err, domain.ErrLoginDomainNotAllowed):
				code = "domain_not_allowed"
			case errors.Is(err, domain.ErrLoginGroupRequired):
				code = "group_required"
			}
			h.Logger.Warn("sign-in refused by the identity provider's settings", "idp", idpObj.Name, "subject", claims.Subject, "err", err)
			loginErrorFor(w, r, method, code)
			return
		}
		claims.Groups = idpObj.Spec.Provisioning.KeepGroups(claims.Groups)
		newMembers = idpObj.Spec.Provisioning.CreatesMembers()
		idle, absolute = idpObj.Spec.Session.Timeouts()
	}
	userID, err := h.Identity.UpsertUser(r.Context(), person)
	if err != nil {
		h.Logger.Error("upsert user", "err", err)
		loginErrorFor(w, r, method, "internal")
		return
	}
	existing, _, err := h.Identity.GetMemberRole(r.Context(), tenant.ID, userID)
	if err != nil {
		loginErrorFor(w, r, method, "internal")
		return
	}
	role := h.Policy.Resolve(claims.Email, claims.Subject, claims.Groups, existing)
	switch {
	case sent.ID != nil: // the provider sent them: that lets them in, and more than reading comes from a role somebody gave
		if role == "" {
			role = RoleViewer
		}
	case existing == "" && !newMembers: // provisioning.jit: false
		role = ""
	}
	if role == "" {
		loginErrorFor(w, r, method, "no_access")
		return
	}
	if err := h.Identity.UpsertMember(r.Context(), tenant.ID, userID, role); err != nil {
		h.Logger.Error("upsert member", "err", err)
		loginErrorFor(w, r, method, "internal")
		return
	}
	var link IdPLink
	if idpObj != nil {
		link = IdPLink{ID: idpObj.ID, Name: idpObj.Name, Subject: claims.Subject, Session: claims.SessionID}
	}
	if _, dropped := SessionGroups(claims.Groups); dropped > 0 {
		h.Logger.Warn("some groups of the sign-in are not kept; access bindings of those groups do not apply", "dropped", dropped, "groups", len(claims.Groups))
	}
	value, rec, err := h.Sessions.CreateFederated(r.Context(), tenant.ID, userID, link, claims.IDToken, claims.Groups, SessionLimits{Idle: idle, Absolute: absolute})
	if err != nil {
		h.Logger.Error("create session", "err", err)
		loginErrorFor(w, r, method, "internal")
		return
	}
	if sent.ID != nil {
		in, err := h.SCIM.LinkSCIMUser(r.Context(), SCIMConnection(tenant.ID, idpObj), *sent.ID, userID)
		if err != nil {
			h.Logger.Error("link the person to what the identity provider sent", "err", err)
			_ = h.Identity.DeleteSession(r.Context(), tenant.ID, rec.ID)
			loginErrorFor(w, r, method, "internal")
			return
		}
		if !in {
			loginErrorFor(w, r, method, "deactivated")
			return
		}
	}
	h.Sessions.SetCookie(w, value, rec.ExpiresAt)
	telemetry.RecordLogin(r.Context(), method, "success")
	http.Redirect(w, r, SafeReturnTo(returnTo), http.StatusFound)
}
