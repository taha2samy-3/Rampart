package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrInvalidIdPType    = errors.New("identity provider: type must be 'oidc' or 'saml'")
	ErrMissingIssuer     = errors.New("identity provider: oidc.issuer is required")
	ErrMissingClientID   = errors.New("identity provider: oidc.clientId is required")
	ErrTenantNotAllowed  = errors.New("identity provider: tenant not permitted by cluster allowlist")
	ErrDomainNotApproved = errors.New("identity provider: email domain claim is not approved")
	ErrSCIMToken         = errors.New("identity provider: provisioning.scim needs tokenSecretRef with name and key")
	ErrSAMLMetadata      = errors.New("identity provider: saml needs exactly one of metadataURL and metadataXML")
	// ErrSAMLIdPInitiated: IdP-initiated sign-in is designed (docs/14 section 5) but not built; accepting the field and
	// ignoring it would hide that (D172).
	ErrSAMLIdPInitiated = errors.New("identity provider: saml.allowIdPInitiated is designed but not built: only SP-initiated sign-in is accepted")
)

type IdPType string

const (
	IdPOIDC IdPType = "oidc"
	IdPSAML IdPType = "saml"
)

// OIDCClaimsConfig specifies claim mappings for OIDC identity assertions.
type OIDCClaimsConfig struct {
	Email  string `json:"email,omitempty"`
	Name   string `json:"name,omitempty"`
	Groups string `json:"groups,omitempty"`
}

// SecretKeyRef references a Kubernetes secret key.
type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// IdPOIDCConfig contains OpenID Connect settings.
type IdPOIDCConfig struct {
	Issuer          string           `json:"issuer"`
	ClientID        string           `json:"clientId"`
	ClientSecret    string           `json:"clientSecret,omitempty"`
	ClientSecretRef *SecretKeyRef    `json:"clientSecretRef,omitempty"`
	Scopes          []string         `json:"scopes,omitempty"`
	Claims          OIDCClaimsConfig `json:"claims,omitempty"`
	// RequireEmailVerified: absent is true. Read it with EmailMustBeVerified.
	RequireEmailVerified *bool `json:"requireEmailVerified,omitempty"`
	// PKCE is always S256; the field may only say so.
	PKCE string `json:"pkce,omitempty"`
	// AcrValues are asked for at the sign-in, and the acr of the ID token must be one of them (D227).
	AcrValues         []string `json:"acrValues,omitempty"`
	BackchannelLogout bool     `json:"backchannelLogout,omitempty"`
}

// IdPSAMLConfig contains SAML 2.0 configuration.
type IdPSAMLConfig struct {
	MetadataURL       string           `json:"metadataURL,omitempty"`
	MetadataXML       string           `json:"metadataXML,omitempty"`
	EntityID          string           `json:"entityID,omitempty"`
	NameIDFormat      string           `json:"nameIDFormat,omitempty"`
	Attributes        OIDCClaimsConfig `json:"attributes,omitempty"`
	AllowIdPInitiated bool             `json:"allowIdPInitiated,omitempty"`
	// SPKeyPairRef names a kubernetes.io/tls Secret (tls.crt, tls.key) in the resource's namespace, or in Rampart's
	// own namespace for a ClusterIdentityProvider: the service provider's key pair (D198).
	SPKeyPairRef *SecretNameRef `json:"spKeyPairRef,omitempty"`
}

// SecretNameRef names a Kubernetes Secret whose keys are fixed by its type.
type SecretNameRef struct {
	Name string `json:"name"`
}

// IdPLoginConfig defines login filters and domain claims (docs/14 section 7, docs/16 D27).
type IdPLoginConfig struct {
	EmailDomains   []string `json:"emailDomains,omitempty"`
	AllowedDomains []string `json:"allowedDomains,omitempty"`
	RequireGroup   string   `json:"requireGroup,omitempty"`
}

// IdPProvisioningConfig defines just-in-time user and group provisioning rules.
type IdPProvisioningConfig struct {
	// JIT: absent is true. false lets in only the people who are members of the tenant already.
	JIT              *bool  `json:"jit,omitempty"`
	GroupFilter      string `json:"groupFilter,omitempty"`
	StripGroupPrefix string `json:"stripGroupPrefix,omitempty"`
	// SCIM lets the provider manage people and groups by itself (D235); nil: it does not.
	SCIM *SCIMConfig `json:"scim,omitempty"`
}

// IdPSessionConfig configures user session lifetimes.
type IdPSessionConfig struct {
	IdleTimeout        string `json:"idleTimeout,omitempty"`
	AbsoluteTimeout    string `json:"absoluteTimeout,omitempty"`
	RevalidateInterval string `json:"revalidateInterval,omitempty"` // designed, not built: refused (D227)
}

// DomainClaimStatus records the verification status of a corporate email domain (docs/16 D27).
type DomainClaimStatus struct {
	Domain           string     `json:"domain"`
	Approved         bool       `json:"approved"`
	Token            string     `json:"token,omitempty"`
	TrustFingerprint string     `json:"trustFingerprint,omitempty"`
	VerifiedAt       *time.Time `json:"verifiedAt,omitempty"`
}

// IdPCondition represents the state of an identity provider at a point in time.
type IdPCondition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"` // "True" | "False" | "Unknown"
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

// IdentityProviderStatus holds controller runtime status and conditions.
type IdentityProviderStatus struct {
	ObservedGeneration int64               `json:"observedGeneration,omitempty"`
	Conditions         []IdPCondition      `json:"conditions,omitempty"`
	RedirectURI        string              `json:"redirectURI,omitempty"`
	Domains            []DomainClaimStatus `json:"domains,omitempty"`
	JWKSLastFetched    *time.Time          `json:"jwksLastFetched,omitempty"`
	Logins24h          int                 `json:"logins24h,omitempty"`
}

// IdentityProviderSpec holds the desired configuration of an IdentityProvider or ClusterIdentityProvider.
type IdentityProviderSpec struct {
	DisplayName    string                `json:"displayName,omitempty"`
	Type           IdPType               `json:"type"`
	AllowedTenants []string              `json:"allowedTenants,omitempty"` // For ClusterIdentityProvider: tenant slugs allowed to use it
	OIDC           *IdPOIDCConfig        `json:"oidc,omitempty"`
	SAML           *IdPSAMLConfig        `json:"saml,omitempty"`
	Login          IdPLoginConfig        `json:"login,omitempty"`
	Provisioning   IdPProvisioningConfig `json:"provisioning,omitempty"`
	Session        IdPSessionConfig      `json:"session,omitempty"`
}

// IdentityProvider is the domain representation of tenant-scoped or cluster-scoped identity providers.
type IdentityProvider struct {
	ID          uuid.UUID              `json:"id"`
	TenantID    *uuid.UUID             `json:"tenantId,omitempty"` // nil for ClusterIdentityProvider
	Namespace   string                 `json:"namespace,omitempty"`
	Name        string                 `json:"name"`
	DisplayName string                 `json:"displayName"`
	Type        IdPType                `json:"type"`
	Spec        IdentityProviderSpec   `json:"spec"`
	Status      IdentityProviderStatus `json:"status"`
	CreatedAt   time.Time              `json:"createdAt"`
	UpdatedAt   time.Time              `json:"updatedAt"`
	// SealedSecrets is IdPSecrets sealed by the operator (D198). It never leaves the server: not in JSON, not in the API.
	SealedSecrets []byte `json:"-"`
	// Secrets is SealedSecrets opened, in the sign-in code only.
	Secrets *IdPSecrets `json:"-"`
}

func validateIdPURL(field, raw string, requireHTTPS bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("identity provider: %s is not a valid URL: %w", field, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("identity provider: %s must use http or https", field)
	}
	if requireHTTPS && scheme != "https" {
		return fmt.Errorf("identity provider: %s must use https for tenant identity providers", field)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("identity provider: %s must include a host", field)
	}
	if u.User != nil {
		return fmt.Errorf("identity provider: %s must not embed credentials", field)
	}
	return nil
}

// Validate checks spec validity.
func (idp *IdentityProvider) Validate() error {
	if idp.Type != IdPOIDC && idp.Type != IdPSAML {
		return ErrInvalidIdPType
	}
	requireHTTPS := idp.TenantID != nil
	if idp.Type == IdPOIDC {
		if idp.Spec.OIDC == nil || strings.TrimSpace(idp.Spec.OIDC.Issuer) == "" {
			return ErrMissingIssuer
		}
		if err := validateIdPURL("oidc.issuer", idp.Spec.OIDC.Issuer, requireHTTPS); err != nil {
			return err
		}
		if strings.TrimSpace(idp.Spec.OIDC.ClientID) == "" {
			return ErrMissingClientID
		}
		if p := strings.TrimSpace(idp.Spec.OIDC.PKCE); p != "" && !strings.EqualFold(p, "S256") {
			return ErrPKCEMethod
		}
	}
	if idp.Type == IdPSAML {
		c := idp.Spec.SAML
		if c == nil || (strings.TrimSpace(c.MetadataURL) == "") == (strings.TrimSpace(c.MetadataXML) == "") {
			return ErrSAMLMetadata
		}
		if strings.TrimSpace(c.MetadataURL) != "" {
			if err := validateIdPURL("saml.metadataURL", c.MetadataURL, requireHTTPS); err != nil {
				return err
			}
		}
		if c.AllowIdPInitiated {
			return ErrSAMLIdPInitiated
		}
	}
	return idp.Spec.validateSignIn()
}

// TrustFingerprint returns a SHA-256 hash of the fields that define who authenticates users for this provider.
// Domain approvals are bound to this fingerprint so changing issuer, clientId, or SAML trust settings invalidates
// prior platform approvals (H53).
func (idp *IdentityProvider) TrustFingerprint() string {
	type fpInput struct {
		Type             string        `json:"type"`
		Issuer           string        `json:"issuer,omitempty"`
		ClientID         string        `json:"clientId,omitempty"`
		ClientSecretRef  *SecretKeyRef `json:"clientSecretRef,omitempty"`
		MetadataURL      string        `json:"metadataURL,omitempty"`
		MetadataXMLHash  string        `json:"metadataXMLHash,omitempty"`
		EntityID         string        `json:"entityID,omitempty"`
		SPKeyPairRefName string        `json:"spKeyPairRefName,omitempty"`
	}
	in := fpInput{Type: strings.ToLower(string(idp.Type))}
	if idp.Spec.OIDC != nil && strings.ToLower(string(idp.Type)) == string(IdPOIDC) {
		in.Issuer = strings.TrimSpace(idp.Spec.OIDC.Issuer)
		in.ClientID = strings.TrimSpace(idp.Spec.OIDC.ClientID)
		in.ClientSecretRef = idp.Spec.OIDC.ClientSecretRef
	}
	if idp.Spec.SAML != nil && strings.ToLower(string(idp.Type)) == string(IdPSAML) {
		in.MetadataURL = strings.TrimSpace(idp.Spec.SAML.MetadataURL)
		if xml := strings.TrimSpace(idp.Spec.SAML.MetadataXML); xml != "" {
			s := sha256.Sum256([]byte(xml))
			in.MetadataXMLHash = hex.EncodeToString(s[:])
		}
		in.EntityID = strings.TrimSpace(idp.Spec.SAML.EntityID)
		if idp.Spec.SAML.SPKeyPairRef != nil {
			in.SPKeyPairRefName = strings.TrimSpace(idp.Spec.SAML.SPKeyPairRef.Name)
		}
	}
	b, _ := json.Marshal(in)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// NeedsReapproval are the domains that a platform admin approved before approvals were bound to the provider's trust settings (D294). Nobody
// knows which settings they looked at then, so nobody of these domains signs in until the approval is given again.
func (idp *IdentityProvider) NeedsReapproval() []string {
	if idp.TenantID == nil {
		return nil
	}
	var out []string
	for _, d := range idp.Status.Domains {
		if d.Approved && d.TrustFingerprint == "" {
			out = append(out, normalDomain(d.Domain))
		}
	}
	return out
}

// IsTenantAllowed checks if a tenant slug is permitted by a ClusterIdentityProvider (docs/16 D27).
// An empty AllowedTenants list allows all tenants.
func (idp *IdentityProvider) IsTenantAllowed(tenantSlug string) bool {
	if len(idp.Spec.AllowedTenants) == 0 {
		return true
	}
	for _, t := range idp.Spec.AllowedTenants {
		if strings.EqualFold(strings.TrimSpace(t), strings.TrimSpace(tenantSlug)) {
			return true
		}
	}
	return false
}

// IsDomainApproved checks if the given email or email domain is approved for login routing (docs/16 D27).
func (idp *IdentityProvider) IsDomainApproved(emailOrDomain string) bool {
	clean := strings.ToLower(strings.TrimSpace(emailOrDomain))
	if clean == "" {
		return false
	}
	if at := strings.LastIndex(clean, "@"); at >= 0 {
		clean = clean[at+1:]
	}
	clean = strings.TrimPrefix(clean, "@")
	if clean == "" {
		return false
	}

	// If no emailDomains specified in spec, domain approval restriction is not triggered
	if len(idp.Spec.Login.EmailDomains) == 0 {
		return true
	}
	if !listsDomain(idp.Spec.Login.EmailDomains, clean) {
		return false
	}
	if idp.TenantID == nil {
		return true // the platform admin wrote the ClusterIdentityProvider: nobody else has to approve its domains (D227)
	}
	// Must be in status.domains with approved == true and a matching trust fingerprint (D27, H53).
	wantFP := idp.TrustFingerprint()
	for _, d := range idp.Status.Domains {
		if normalDomain(d.Domain) == clean && d.Approved && d.TrustFingerprint != "" && d.TrustFingerprint == wantFP {
			return true
		}
	}
	return false
}
