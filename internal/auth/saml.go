package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"

	"rampart/internal/domain"
)

// SAML 2.0 service provider (docs/14 section 5, D172), built on github.com/crewjam/saml, which verifies the XML
// signature against the certificates in the IdP's metadata and checks the destination, audience, time conditions,
// InResponseTo and the replay cache. On top of it Rampart requires a signed Assertion (a signed Response alone is not
// enough), refuses SHA-1, IdP-initiated sign-in and the artifact binding, and takes every address from
// server.publicUrl, never from the request's Host header. Encrypted assertions are refused, because no SP key is
// configured (spKeyPairRef is not built).

func init() {
	// docs/14 section 5: NotBefore/NotOnOrAfter with 60 s of skew (the library's default is 180 s).
	saml.MaxClockSkew = 60 * time.Second
}

// SAMLReplayStore records accepted assertion ids so that each is accepted once, across every server replica.
type SAMLReplayStore interface {
	// ConsumeSAMLAssertion records key until expiresAt and returns false when it was already recorded.
	ConsumeSAMLAssertion(ctx context.Context, key string, expiresAt time.Time) (bool, error)
}

// samlReplayReleaser is implemented by replay stores that can release a key if a downstream step fails.
type samlReplayReleaser interface {
	ReleaseSAMLAssertion(ctx context.Context, key string) error
}

// OIDCLogoutStore optionally commits back-channel logout replay recording and session revocation in one transaction.
type OIDCLogoutStore interface {
	RevokeOIDCBackchannelLogout(ctx context.Context, key string, expiresAt time.Time, idpID uuid.UUID, subject string, sessions []string) (fresh bool, revoked int64, err error)
}

// samlReplayCache adapts a SAMLReplayStore to the library's cache, keyed by identity provider.
type samlReplayCache struct {
	store SAMLReplayStore
	idp   string
}

func (c samlReplayCache) Consume(id string, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ok, err := c.store.ConsumeSAMLAssertion(ctx, c.idp+"|"+id, expiresAt)
	if err != nil {
		return err
	}
	if !ok {
		return saml.ErrAssertionReplayed
	}
	return nil
}

// samlMetadataTTL is how long IdP metadata fetched by URL is kept before it is fetched again (docs/14: daily).
const samlMetadataTTL = 24 * time.Hour

type samlMetadataEntry struct {
	key     string // what it was built from: the metadata URL or a hash of the inline XML
	md      *saml.EntityDescriptor
	fetched time.Time
}

var (
	samlMetadataMu    sync.Mutex
	samlMetadataCache = map[string]samlMetadataEntry{}
)

func idpCacheKey(idpObj *domain.IdentityProvider) string {
	if idpObj.TenantID != nil {
		return idpObj.TenantID.String() + "/" + idpObj.Name
	}
	return idpObj.Name
}

// samlIdPMetadata returns the IdP's metadata: the inline XML, or the document at metadataURL, cached for a day.
func (h *Handlers) samlIdPMetadata(ctx context.Context, idpObj *domain.IdentityProvider) (*saml.EntityDescriptor, error) {
	cfg := idpObj.Spec.SAML
	cacheID := idpCacheKey(idpObj)
	var key string
	switch {
	case strings.TrimSpace(cfg.MetadataXML) != "":
		sum := sha256.Sum256([]byte(cfg.MetadataXML))
		key = "xml:" + hex.EncodeToString(sum[:])
	case strings.TrimSpace(cfg.MetadataURL) != "":
		key = "url:" + strings.TrimSpace(cfg.MetadataURL)
	default:
		return nil, errors.New("saml: metadataURL or metadataXML is required")
	}
	samlMetadataMu.Lock()
	e, ok := samlMetadataCache[cacheID]
	samlMetadataMu.Unlock()
	if ok && e.key == key && (strings.HasPrefix(key, "xml:") || time.Since(e.fetched) < samlMetadataTTL) {
		return e.md, nil
	}
	var raw []byte
	if strings.HasPrefix(key, "xml:") {
		raw = []byte(cfg.MetadataXML)
	} else {
		client := h.MetadataClient
		if client == nil {
			client = NewIdPHTTPClient(10*time.Second, h.IdPSSRFAllowlist, false)
		} else {
			client = withIdPRedirects(client)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(cfg.MetadataURL), nil)
		if err != nil {
			return nil, fmt.Errorf("saml: metadataURL: %w", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("saml: fetching metadata: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("saml: fetching metadata: HTTP %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if err != nil {
			return nil, fmt.Errorf("saml: reading metadata: %w", err)
		}
	}
	md, err := parseIdPMetadata(raw)
	if err != nil {
		return nil, err
	}
	samlMetadataMu.Lock()
	samlMetadataCache[cacheID] = samlMetadataEntry{key: key, md: md, fetched: time.Now()}
	samlMetadataMu.Unlock()
	return md, nil
}

// parseIdPMetadata reads an EntityDescriptor, or the first EntityDescriptor with an IDPSSODescriptor inside an
// EntitiesDescriptor.
func parseIdPMetadata(raw []byte) (*saml.EntityDescriptor, error) {
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err == nil && ed.EntityID != "" {
		if len(ed.IDPSSODescriptors) == 0 {
			return nil, errors.New("saml: metadata has no IDPSSODescriptor")
		}
		return &ed, nil
	}
	var eds saml.EntitiesDescriptor
	if err := xml.Unmarshal(raw, &eds); err != nil {
		return nil, fmt.Errorf("saml: metadata is not an EntityDescriptor or EntitiesDescriptor: %w", err)
	}
	for i := range eds.EntityDescriptors {
		if len(eds.EntityDescriptors[i].IDPSSODescriptors) > 0 {
			return &eds.EntityDescriptors[i], nil
		}
	}
	return nil, errors.New("saml: metadata has no IDPSSODescriptor")
}

// samlAddresses are the service provider's addresses for one identity provider, all under server.publicUrl.
func (h *Handlers) samlAddresses(idpName string) (metadataURL, acsURL url.URL, err error) {
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(h.PublicURL), "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return url.URL{}, url.URL{}, errors.New("saml: server.publicUrl must be set to an absolute URL")
	}
	metadataURL, acsURL = *base, *base
	metadataURL.Path = path.Join(base.Path, "/auth/saml", idpName, "metadata")
	acsURL.Path = path.Join(base.Path, "/auth/saml", idpName, "acs")
	return metadataURL, acsURL, nil
}

// samlSLOURL is the Single Logout address of one identity provider (D199). The IdP sends its LogoutRequest there
// without the browser's Rampart cookies (a cross-site POST carries no Lax cookie), so a tenant's provider, whose name
// is unique only within its tenant, has the tenant in the address. A cluster-wide provider has none.
func (h *Handlers) samlSLOURL(idpObj *domain.IdentityProvider, tenantSlug string) (url.URL, error) {
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(h.PublicURL), "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return url.URL{}, errors.New("saml: server.publicUrl must be set to an absolute URL")
	}
	slo := *base
	slo.Path = path.Join(base.Path, "/auth/saml", idpObj.Name, "slo")
	slo.RawQuery = ""
	if idpObj.TenantID != nil {
		if tenantSlug == "" {
			return url.URL{}, errors.New("saml: a tenant's identity provider needs its tenant for the logout address")
		}
		slo.RawQuery = url.Values{"tenant": {tenantSlug}}.Encode()
	}
	return slo, nil
}

// applySPKeyPair gives the service provider its key pair, from the provider's sealed Secret (D198): requests and
// logout messages are then signed (RSA-SHA256), encrypted assertions open, and the metadata publishes the
// certificate for signing and encryption. Without a key pair nothing is signed and an encrypted assertion is refused.
func (h *Handlers) applySPKeyPair(sp *saml.ServiceProvider, idpObj *domain.IdentityProvider) error {
	sec := idpObj.Secrets
	if sec == nil || sec.SPCertPEM == "" || sec.SPKeyPEM == "" {
		return nil
	}
	cert, key, err := domain.ParseSPKeyPair(sec.SPCertPEM, sec.SPKeyPEM, h.clock())
	if err != nil {
		return fmt.Errorf("saml: the service provider key pair of %s: %w", idpObj.Name, err)
	}
	sp.Key, sp.Certificate = key, cert
	sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	return nil
}

// clock is the sessions' clock (tests set it), or the wall clock.
func (h *Handlers) clock() time.Time {
	if h.Sessions != nil {
		return h.Sessions.now()
	}
	return time.Now()
}

// samlServiceProvider builds the library's service provider for one identity provider.
func (h *Handlers) samlServiceProvider(ctx context.Context, idpObj *domain.IdentityProvider, tenantSlug string) (*saml.ServiceProvider, error) {
	cfg := idpObj.Spec.SAML
	if cfg == nil {
		return nil, errors.New("saml: the identity provider has no saml configuration")
	}
	if h.SAMLReplay == nil {
		return nil, errors.New("saml: no replay cache, so assertions cannot be accepted")
	}
	metadataURL, acsURL, err := h.samlAddresses(idpObj.Name)
	if err != nil {
		return nil, err
	}
	sloURL, err := h.samlSLOURL(idpObj, tenantSlug)
	if err != nil {
		return nil, err
	}
	md, err := h.samlIdPMetadata(ctx, idpObj)
	if err != nil {
		return nil, err
	}
	entityID := strings.TrimSpace(cfg.EntityID)
	if entityID == "" {
		entityID = metadataURL.String()
	}
	sp := &saml.ServiceProvider{
		EntityID:             entityID,
		MetadataURL:          metadataURL,
		AcsURL:               acsURL,
		SloURL:               sloURL,
		LogoutBindings:       []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
		IDPMetadata:          md,
		AllowIDPInitiated:    false,
		RejectSHA1Signatures: true,
		ReplayCache:          samlReplayCache{store: h.SAMLReplay, idp: idpCacheKey(idpObj)},
	}
	if f := strings.TrimSpace(cfg.NameIDFormat); f != "" {
		sp.AuthnNameIDFormat = saml.NameIDFormat(f)
	}
	if err := h.applySPKeyPair(sp, idpObj); err != nil {
		return nil, err
	}
	return sp, nil
}

// samlLogin starts an SP-initiated sign-in: an AuthnRequest by HTTP-Redirect, the response expected by HTTP-POST.
func (h *Handlers) samlLogin(w http.ResponseWriter, r *http.Request, idpObj *domain.IdentityProvider, idp, tenant string) {
	if h.Sessions == nil {
		problem(w, r, http.StatusNotFound, "not-found", "Unknown sign-in method", "")
		return
	}
	sp, err := h.samlServiceProvider(r.Context(), idpObj, tenant)
	if err != nil {
		h.Logger.Error("saml login", "idp", idp, "err", err)
		problem(w, r, http.StatusBadGateway, "upstream-unavailable", "The identity provider cannot be used",
			"Check the identity provider's SAML metadata and server.publicUrl.")
		return
	}
	ssoURL := sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	if ssoURL == "" {
		problem(w, r, http.StatusBadGateway, "upstream-unavailable", "The identity provider has no HTTP-Redirect sign-in endpoint", "")
		return
	}
	authReq, err := sp.MakeAuthenticationRequest(ssoURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		h.Logger.Error("saml authn request", "idp", idp, "err", err)
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot start sign-in", "")
		return
	}
	relay, err := randomToken()
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot start sign-in", "")
		return
	}
	redirect, err := authReq.Redirect(relay, sp)
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot start sign-in", "")
		return
	}
	st := loginState{
		State: relay, Tenant: tenant, ReturnTo: SafeReturnTo(r.URL.Query().Get("return_to")),
		Expires: h.Sessions.now().Add(10 * time.Minute), IdP: idp, RequestID: authReq.ID,
	}
	if err := h.Sessions.setSAMLLoginState(w, st); err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "Cannot start sign-in", "")
		return
	}
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// samlACS serves POST /auth/saml/{idp}/acs: the IdP's Response, by HTTP-POST.
func (h *Handlers) samlACS(w http.ResponseWriter, r *http.Request) {
	if h.Sessions == nil || h.IdPs == nil {
		http.NotFound(w, r)
		return
	}
	idp := r.PathValue("idp")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		loginErrorFor(w, r, "saml", "invalid_response")
		return
	}
	st, err := h.Sessions.takeSAMLLoginState(w, r)
	if err != nil || st.IdP != idp || st.RequestID == "" || r.PostForm.Get("RelayState") != st.State {
		// No SP-initiated sign-in in progress: IdP-initiated sign-in is not accepted (docs/14: off by default, D172).
		loginErrorFor(w, r, "saml", "invalid_state")
		return
	}
	if r.PostForm.Get("SAMLart") != "" || r.PostForm.Get("SAMLResponse") == "" {
		loginErrorFor(w, r, "saml", "invalid_response") // only the HTTP-POST binding is offered
		return
	}
	var tenantID *uuid.UUID
	if h.Tenants != nil {
		if t, err := h.Tenants.GetTenantBySlug(r.Context(), st.Tenant); err == nil && t != nil {
			tenantID = &t.ID
		}
	}
	idpObj, err := h.IdPs.GetIdentityProvider(r.Context(), tenantID, idp)
	if err != nil || idpObj == nil || idpObj.Type != domain.IdPSAML {
		loginErrorFor(w, r, "saml", "idp_not_found")
		return
	}
	if idpObj.TenantID == nil && st.Tenant != "" && !idpObj.IsTenantAllowed(st.Tenant) {
		loginErrorFor(w, r, "saml", "no_access")
		return
	}
	sp, err := h.samlServiceProvider(r.Context(), idpObj, st.Tenant)
	if err != nil {
		h.Logger.Error("saml acs", "idp", idp, "err", err)
		loginErrorFor(w, r, "saml", "idp_error")
		return
	}
	assertion, err := sp.ParseResponse(r, []string{st.RequestID})
	if err != nil {
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			err = ire.PrivateErr
		}
		h.Logger.Warn("saml response refused", "idp", idp, "err", err)
		loginErrorFor(w, r, "saml", "invalid_response")
		return
	}
	if assertion.Signature == nil {
		h.Logger.Warn("saml response refused", "idp", idp, "err", "the assertion is not signed (docs/14 section 5)")
		loginErrorFor(w, r, "saml", "invalid_response")
		return
	}
	claims, err := samlClaims(assertion, idpObj.Spec.SAML.Attributes, sp.IDPMetadata.EntityID)
	if err != nil {
		h.Logger.Warn("saml response refused", "idp", idp, "err", err)
		loginErrorFor(w, r, "saml", "invalid_response")
		return
	}
	h.finishLogin(w, r, "saml", idpObj, claims, st.Tenant, st.ReturnTo)
}

// samlClaims maps a verified assertion to Rampart's identity (docs/14 section 3). The subject is the NameID, under
// the IdP's entity id as issuer; email, name and groups come from the configured attribute names, or from the common
// ones when none is configured.
func samlClaims(a *saml.Assertion, attrs domain.OIDCClaimsConfig, issuer string) (Claims, error) {
	c := Claims{Issuer: issuer}
	if a.Subject != nil && a.Subject.NameID != nil {
		c.Subject = strings.TrimSpace(a.Subject.NameID.Value)
	}
	if c.Subject == "" {
		return Claims{}, errors.New("saml: the assertion has no NameID")
	}
	for _, as := range a.AuthnStatements {
		if v := strings.TrimSpace(as.SessionIndex); v != "" {
			c.SessionID = v // what a LogoutRequest names to end this session (D199)
			break
		}
	}
	match := func(name, friendly, configured string, defaults ...string) bool {
		if configured != "" {
			return strings.EqualFold(name, configured) || strings.EqualFold(friendly, configured)
		}
		for _, d := range defaults {
			if strings.EqualFold(name, d) || strings.EqualFold(friendly, d) {
				return true
			}
		}
		return false
	}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vals []string
			for _, v := range at.Values {
				if s := strings.TrimSpace(v.Value); s != "" {
					vals = append(vals, s)
				}
			}
			if len(vals) == 0 {
				continue
			}
			switch {
			case match(at.Name, at.FriendlyName, attrs.Email, "email", "mail",
				"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3"):
				if c.Email == "" {
					c.Email = vals[0]
				}
			case match(at.Name, at.FriendlyName, attrs.Name, "displayName", "name",
				"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:2.16.840.1.113730.3.1.241"):
				if c.Name == "" {
					c.Name = vals[0]
				}
			case match(at.Name, at.FriendlyName, attrs.Groups, "groups", "memberOf",
				"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"):
				c.Groups = append(c.Groups, vals...)
			}
		}
	}
	if c.Email == "" && strings.Contains(c.Subject, "@") {
		c.Email = c.Subject
	}
	return c, nil
}

// samlMetadata serves GET /auth/saml/{idp}/metadata: the service provider's metadata for that identity provider.
func (h *Handlers) samlMetadata(w http.ResponseWriter, r *http.Request) {
	idp := strings.TrimSpace(r.PathValue("idp"))
	metadataURL, acsURL, err := h.samlAddresses(idp)
	if err != nil {
		problem(w, r, http.StatusServiceUnavailable, "not-configured", "SAML is not configured", err.Error())
		return
	}
	sp := saml.ServiceProvider{EntityID: metadataURL.String(), MetadataURL: metadataURL, AcsURL: acsURL}
	if h.IdPs != nil {
		var tenantID *uuid.UUID
		tenant := r.URL.Query().Get("tenant")
		if h.Tenants != nil && tenant != "" {
			if t, err := h.Tenants.GetTenantBySlug(r.Context(), tenant); err == nil && t != nil {
				tenantID = &t.ID
			}
		}
		idpObj, err := h.IdPs.GetIdentityProvider(r.Context(), tenantID, idp)
		if err != nil {
			h.Logger.Error("saml metadata", "idp", idp, "err", err)
			problem(w, r, http.StatusServiceUnavailable, "not-configured", "The identity provider cannot be read", "")
			return
		}
		if idpObj != nil && idpObj.Spec.SAML != nil {
			if e := strings.TrimSpace(idpObj.Spec.SAML.EntityID); e != "" {
				sp.EntityID = e
			}
			// The logout address and the key pair are published only for a provider that exists: the IdP's
			// administrator copies them from here (D199).
			if slo, err := h.samlSLOURL(idpObj, tenant); err == nil {
				sp.SloURL = slo
				sp.LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}
			}
			if err := h.applySPKeyPair(&sp, idpObj); err != nil {
				h.Logger.Error("saml metadata", "idp", idp, "err", err)
				problem(w, r, http.StatusServiceUnavailable, "not-configured", "The service provider key pair cannot be used", "")
				return
			}
		}
	}
	doc, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "internal", "SAML metadata error", "")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(append([]byte(xml.Header), doc...))
}
