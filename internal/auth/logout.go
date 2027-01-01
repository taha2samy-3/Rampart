package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/google/uuid"

	"rampart/internal/domain"
)

// SessionRevoker ends the sessions an identity provider says are over (D199). It runs across tenants: a cluster-wide
// provider's sessions live in many. The PostgreSQL store does it on the system connection.
type SessionRevoker interface {
	RevokeIdPSessions(ctx context.Context, idpID uuid.UUID, subject string, sessions []string) (int64, error)
}

// federatedLogout starts the logout at the identity provider the session was signed in with, and returns where the
// browser goes next: the OIDC end_session_endpoint, or the IdP's SAML Single Logout service with a signed
// LogoutRequest. "" when there is nothing to do there: a local session, a provider removed or replaced since the
// sign-in, an OIDC provider without end_session_endpoint, a SAML provider without a key pair or an HTTP-Redirect
// logout service. Rampart's own session is ended by the caller in every case.
func (h *Handlers) federatedLogout(w http.ResponseWriter, r *http.Request, p *SessionPrincipal) string {
	link := p.Session.IdP
	if !link.Federated() || h.IdPs == nil {
		return ""
	}
	ctx := r.Context()
	tenantID := p.Session.TenantID
	idpObj, err := h.IdPs.GetIdentityProvider(ctx, &tenantID, link.Name)
	if err != nil || idpObj == nil || idpObj.ID != link.ID {
		return "" // gone or replaced: its sessions are not the ones this one came from
	}
	switch idpObj.Type {
	case domain.IdPOIDC:
		if idpObj.Spec.OIDC == nil {
			return ""
		}
		hint, err := h.Sessions.OpenIDToken(p.Session)
		if err != nil {
			h.Logger.Warn("oidc logout: the ID token does not open; logout goes without id_token_hint", "idp", link.Name, "err", err)
			hint = ""
		}
		redir := h.oidcRedirectURL(r, idpObj.Name)
		if redir == "" {
			return ""
		}
		client := h.getOrInitOIDCClient(idpObj, redir)
		return client.EndSessionURL(ctx, hint, h.postLogoutRedirect(r))
	case domain.IdPSAML:
		tenantSlug := h.tenantOf(ctx, tenantID)["slug"]
		sp, err := h.samlServiceProvider(ctx, idpObj, tenantSlug)
		if err != nil {
			h.Logger.Warn("saml logout: the provider cannot be used; logout is local", "idp", link.Name, "err", err)
			return ""
		}
		if sp.Key == nil {
			// An unsigned LogoutRequest is refused by most IdPs and proves nothing: without the SP key pair the
			// logout stays local (D199).
			return ""
		}
		slo := sp.GetSLOBindingLocation(saml.HTTPRedirectBinding)
		if slo == "" {
			return ""
		}
		req, err := sp.MakeLogoutRequest(slo, link.Subject, saml.WithSessionIndex(link.Session))
		if err != nil {
			h.Logger.Error("saml logout request", "idp", link.Name, "err", err)
			return ""
		}
		relay, err := randomToken()
		if err != nil {
			return ""
		}
		u, err := sp.RedirectLogoutRequestURL(req, relay)
		if err != nil {
			h.Logger.Error("saml logout request", "idp", link.Name, "err", err)
			return ""
		}
		st := loginState{State: relay, Tenant: tenantSlug, IdP: idpObj.Name, RequestID: req.ID, Expires: h.clock().Add(10 * time.Minute)}
		if err := h.Sessions.setSAMLLogoutState(w, st); err != nil {
			return ""
		}
		return u.String()
	}
	return ""
}

// oidcRedirectURL is the callback address the sign-in used for this provider, so the cached client is shared.
func (h *Handlers) oidcRedirectURL(r *http.Request, idp string) string {
	base := h.canonicalBaseURL(r)
	if base == "" {
		return ""
	}
	return base + "/auth/oidc/" + url.PathEscape(idp) + "/callback"
}

// postLogoutRedirect is where the OIDC provider sends the browser back after logout: the root of server.publicUrl.
// It must be registered at the provider as a post-logout redirect URI. "" without server.publicUrl, and the provider
// then shows its own page.
func (h *Handlers) postLogoutRedirect(_ *http.Request) string {
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(h.PublicURL), "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return ""
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/"
	base.RawQuery, base.Fragment = "", ""
	return base.String()
}

// samlSLO serves GET and POST /auth/saml/{idp}/slo (D199): the IdP's LogoutResponse to Rampart's LogoutRequest, or the
// IdP's own LogoutRequest, by HTTP-Redirect or HTTP-POST.
func (h *Handlers) samlSLO(w http.ResponseWriter, r *http.Request) {
	if h.Sessions == nil || h.IdPs == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			problem(w, r, http.StatusBadRequest, "bad-request", "Malformed logout message", "")
			return
		}
	}
	switch {
	case r.URL.Query().Get("SAMLResponse") != "" || r.PostFormValue("SAMLResponse") != "":
		h.samlLogoutResponse(w, r)
	case r.URL.Query().Get("SAMLRequest") != "" || r.PostFormValue("SAMLRequest") != "":
		h.samlLogoutRequest(w, r)
	default:
		problem(w, r, http.StatusBadRequest, "bad-request", "No SAML logout message", "")
	}
}

// samlLogoutResponse ends Rampart's SP-initiated logout. Rampart's session is already gone; the response is checked
// so a failure at the IdP is logged, and the browser goes home either way.
func (h *Handlers) samlLogoutResponse(w http.ResponseWriter, r *http.Request) {
	idp := r.PathValue("idp")
	home := h.postLogoutRedirect(r)
	if home == "" {
		home = "/"
	}
	st, err := h.Sessions.takeSAMLLogoutState(w, r)
	relay := r.URL.Query().Get("RelayState")
	if relay == "" {
		relay = r.PostFormValue("RelayState")
	}
	if err != nil || st.IdP != idp || st.RequestID == "" || relay != st.State {
		h.Logger.Warn("saml logout response without the logout it answers", "idp", idp)
		http.Redirect(w, r, home, http.StatusFound)
		return
	}
	idpObj, sp, err := h.samlProviderFor(r.Context(), idp, st.Tenant)
	if err != nil {
		h.Logger.Warn("saml logout response", "idp", idp, "err", err)
		http.Redirect(w, r, home, http.StatusFound)
		return
	}
	if _, err := sp.ParseLogoutResponse(r, []string{st.RequestID}); err != nil {
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			err = ire.PrivateErr
		}
		h.Logger.Warn("saml logout response refused", "idp", idpObj.Name, "err", err)
	}
	http.Redirect(w, r, home, http.StatusFound)
}

// samlLogoutRequest is the IdP ending a session (IdP-initiated Single Logout). The request must be signed by the IdP
// and not seen before; the sessions it names are ended in every tenant, and the IdP gets a signed LogoutResponse.
func (h *Handlers) samlLogoutRequest(w http.ResponseWriter, r *http.Request) {
	idp := r.PathValue("idp")
	tenant := r.URL.Query().Get("tenant")
	idpObj, sp, err := h.samlProviderFor(r.Context(), idp, tenant)
	if err != nil {
		h.Logger.Warn("saml logout request", "idp", idp, "err", err)
		problem(w, r, http.StatusBadRequest, "bad-request", "Unknown identity provider", "")
		return
	}
	req, err := sp.ValidateLogoutRequest(r)
	if err != nil {
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			err = ire.PrivateErr
		}
		h.Logger.Warn("saml logout request refused", "idp", idp, "err", err)
		problem(w, r, http.StatusBadRequest, "bad-request", "The logout request is not valid", "")
		return
	}
	if req.NameID == nil || strings.TrimSpace(req.NameID.Value) == "" {
		h.Logger.Warn("saml logout request refused", "idp", idp, "err", "no NameID")
		problem(w, r, http.StatusBadRequest, "bad-request", "The logout request names no one", "")
		return
	}
	subject := strings.TrimSpace(req.NameID.Value)
	var indexes []string
	for _, si := range req.AllSessionIndexes() {
		if v := strings.TrimSpace(si.Value); v != "" {
			indexes = append(indexes, v)
		}
	}
	status := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
	if h.Revoker == nil {
		h.Logger.Error("saml logout request: no session revoker", "idp", idp)
		status.StatusCode.Value = saml.StatusResponder
	} else if n, err := h.Revoker.RevokeIdPSessions(r.Context(), idpObj.ID, subject, indexes); err != nil {
		h.Logger.Error("saml logout request: revoke", "idp", idp, "err", err)
		status.StatusCode.Value = saml.StatusResponder
	} else {
		h.Logger.Info("saml single logout", "idp", idp, "sessions", n)
		h.auditIdPLogout(r, idpObj, "saml_single_logout", n)
	}
	if p, err := h.Sessions.Principal(r); err != nil || (p.Session.IdP.ID == idpObj.ID && p.Session.IdP.Subject == subject) {
		h.Sessions.ClearCookie(w) // this browser's session, if it was one of them
	}
	relay := r.URL.Query().Get("RelayState")
	if relay == "" {
		relay = r.PostFormValue("RelayState")
	}
	if sp.GetSLOBindingLocation(saml.HTTPRedirectBinding) != "" {
		u, err := sp.MakeRedirectLogoutResponseWithStatus(req.ID, relay, status)
		if err != nil {
			problem(w, r, http.StatusInternalServerError, "internal", "Cannot answer the logout request", "")
			return
		}
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	dest := sp.GetSLOBindingLocation(saml.HTTPPostBinding)
	if dest == "" {
		w.WriteHeader(http.StatusOK) // the IdP has no logout service to answer to; the sessions are ended
		return
	}
	resp, err := sp.MakeLogoutResponseWithStatus(dest, req.ID, status)
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot answer the logout request", "")
		return
	}
	nonce, err := randomToken()
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot answer the logout request", "")
		return
	}
	csp := "default-src 'none'; script-src 'nonce-" + nonce + "'; frame-ancestors 'none'; base-uri 'none'"
	if du, err := url.Parse(dest); err == nil && du.Scheme != "" && du.Host != "" {
		csp += "; form-action " + du.Scheme + "://" + du.Host
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(resp.PostWithNonce(relay, nonce))
}

// samlProviderFor loads a SAML provider (a tenant's when tenantSlug names one, else the cluster-wide one) and its
// service provider.
func (h *Handlers) samlProviderFor(ctx context.Context, idp, tenantSlug string) (*domain.IdentityProvider, *saml.ServiceProvider, error) {
	var tenantID *uuid.UUID
	if tenantSlug != "" {
		if h.Tenants == nil {
			return nil, nil, fmt.Errorf("no tenant lookup")
		}
		t, err := h.Tenants.GetTenantBySlug(ctx, tenantSlug)
		if err != nil || t == nil {
			return nil, nil, fmt.Errorf("unknown tenant %q", tenantSlug)
		}
		tenantID = &t.ID
	}
	idpObj, err := h.IdPs.GetIdentityProvider(ctx, tenantID, idp)
	if err != nil {
		return nil, nil, err
	}
	if idpObj == nil || idpObj.Type != domain.IdPSAML {
		return nil, nil, fmt.Errorf("no SAML identity provider %q", idp)
	}
	sp, err := h.samlServiceProvider(ctx, idpObj, tenantSlug)
	if err != nil {
		return nil, nil, err
	}
	return idpObj, sp, nil
}

// oidcBackchannelLogout serves POST /auth/oidc/{idp}/backchannel-logout (OpenID Connect Back-Channel Logout 1.0,
// D199): the provider posts a signed logout token, and the sessions it names end in every tenant. A tenant's
// provider has its tenant in the address (?tenant=), since the call carries no cookie. Only for a provider with
// oidc.backchannelLogout set.
func (h *Handlers) oidcBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code, desc string) {
		writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
	}
	if h.IdPs == nil || h.Revoker == nil || h.SAMLReplay == nil {
		fail(http.StatusNotImplemented, "unsupported", "back-channel logout is not available")
		return
	}
	idp := r.PathValue("idp")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "invalid_request", "malformed form")
		return
	}
	raw := r.PostForm.Get("logout_token")
	if raw == "" {
		fail(http.StatusBadRequest, "invalid_request", "logout_token is required")
		return
	}
	var tenantID *uuid.UUID
	if slug := r.URL.Query().Get("tenant"); slug != "" {
		t, err := h.Tenants.GetTenantBySlug(r.Context(), slug)
		if err != nil || t == nil {
			fail(http.StatusBadRequest, "invalid_request", "unknown tenant")
			return
		}
		tenantID = &t.ID
	}
	idpObj, err := h.IdPs.GetIdentityProvider(r.Context(), tenantID, idp)
	if err != nil || idpObj == nil || idpObj.Type != domain.IdPOIDC || idpObj.Spec.OIDC == nil {
		fail(http.StatusBadRequest, "invalid_request", "unknown identity provider")
		return
	}
	if tenantID != nil && (idpObj.TenantID == nil || *idpObj.TenantID != *tenantID) {
		// The tenant's own provider was asked for and only a cluster-wide one of that name exists: refuse, so a
		// tenant address never reaches another provider's sessions.
		fail(http.StatusBadRequest, "invalid_request", "unknown identity provider")
		return
	}
	if !idpObj.Spec.OIDC.BackchannelLogout {
		fail(http.StatusBadRequest, "invalid_request", "back-channel logout is not enabled for this identity provider")
		return
	}
	redir := h.oidcRedirectURL(r, idpObj.Name)
	if redir == "" {
		fail(http.StatusBadRequest, "invalid_request", "cannot determine server base URL")
		return
	}
	client := h.getOrInitOIDCClient(idpObj, redir)
	lt, err := client.VerifyLogoutToken(r.Context(), raw, h.clock())
	if err != nil {
		h.Logger.Warn("oidc logout token refused", "idp", idp, "err", err)
		fail(http.StatusBadRequest, "invalid_request", "the logout token is not valid")
		return
	}
	var sessions []string
	if lt.SessionID != "" {
		sessions = []string{lt.SessionID}
	}
	// jti is single use (section 2.6, step 7). Kept for twice the window iat is accepted in.
	sum := sha256.Sum256([]byte(lt.Issuer + "\x1f" + lt.JTI))
	replayKey := "oidc-logout:" + hex.EncodeToString(sum[:])
	expiresAt := lt.IssuedAt.Add(2 * logoutTokenMaxAge)
	var (
		fresh bool
		n     int64
	)
	if atomic, ok := h.Revoker.(OIDCLogoutStore); ok {
		fresh, n, err = atomic.RevokeOIDCBackchannelLogout(r.Context(), replayKey, expiresAt, idpObj.ID, lt.Subject, sessions)
		if err != nil {
			h.Logger.Error("oidc back-channel logout: atomic revoke", "idp", idp, "err", err)
			fail(http.StatusInternalServerError, "server_error", "the sessions could not be ended")
			return
		}
		if !fresh {
			h.Logger.Warn("oidc logout token replayed", "idp", idp)
			fail(http.StatusBadRequest, "invalid_request", "the logout token was already used")
			return
		}
	} else {
		fresh, err = h.SAMLReplay.ConsumeSAMLAssertion(r.Context(), replayKey, expiresAt)
		if err != nil {
			fail(http.StatusInternalServerError, "server_error", "the logout token cannot be recorded")
			return
		}
		if !fresh {
			h.Logger.Warn("oidc logout token replayed", "idp", idp)
			fail(http.StatusBadRequest, "invalid_request", "the logout token was already used")
			return
		}
		n, err = h.Revoker.RevokeIdPSessions(r.Context(), idpObj.ID, lt.Subject, sessions)
		if err != nil {
			if rel, ok := h.SAMLReplay.(samlReplayReleaser); ok {
				_ = rel.ReleaseSAMLAssertion(r.Context(), replayKey)
			}
			h.Logger.Error("oidc back-channel logout: revoke", "idp", idp, "err", err)
			fail(http.StatusInternalServerError, "server_error", "the sessions could not be ended")
			return
		}
	}
	h.Logger.Info("oidc back-channel logout", "idp", idp, "sessions", n)
	h.auditIdPLogout(r, idpObj, "oidc_backchannel_logout", n)
	w.WriteHeader(http.StatusOK)
}

// auditIdPLogout records a logout the identity provider asked for, in the provider's tenant. A cluster-wide
// provider's sessions span tenants: its record is the log line.
func (h *Handlers) auditIdPLogout(r *http.Request, idpObj *domain.IdentityProvider, action string, n int64) {
	if idpObj.TenantID == nil {
		return
	}
	h.auditAs(r, *idpObj.TenantID, "idp:"+idpObj.Name, action, "identity_provider", idpObj.Name, map[string]any{"sessions": n})
}
