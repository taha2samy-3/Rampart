package query

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/scim"
	"rampart/internal/store"
)

// IdentityProviderReader lists tenant and cluster identity providers (Phase 4).
type IdentityProviderReader interface {
	ListIdentityProviders(ctx context.Context, tenantID *uuid.UUID) ([]domain.IdentityProvider, error)
}

// IdentityProviderSummary is the secret-free view returned by GET /api/v1/identity-providers.
type IdentityProviderSummary struct {
	ID           uuid.UUID `json:"id"`
	Scope        string    `json:"scope"` // "cluster" or "tenant"
	Name         string    `json:"name"`
	DisplayName  string    `json:"display_name,omitempty"`
	Type         string    `json:"type"` // "oidc" or "saml"
	Enabled      bool      `json:"enabled"`
	Issuer       string    `json:"issuer,omitempty"`
	EntityID     string    `json:"entity_id,omitempty"`
	MetadataURL  string    `json:"metadata_url,omitempty"`
	EmailDomains []string  `json:"email_domains,omitempty"`
	// UnapprovedDomains are those of EmailDomains that a platform admin has not approved: their people are refused (D27).
	UnapprovedDomains []string `json:"unapproved_domains,omitempty"`
	SAMLMetadataEP    string   `json:"saml_metadata_endpoint,omitempty"`
	// SCIM is there when the provider manages people and groups by itself (D235).
	SCIM *IdentityProviderSCIM `json:"scim,omitempty"`
}

// IdentityProviderSCIM is where a provider sends people and groups, and what it sent to this tenant.
type IdentityProviderSCIM struct {
	Endpoint string `json:"endpoint"`
	store.SCIMSummary
}

// SCIMSummaryReader counts what a provider sent.
type SCIMSummaryReader interface {
	SCIMSummaryOf(ctx context.Context, tenantID, idpID uuid.UUID) (store.SCIMSummary, error)
}

// handleListIdentityProviders handles GET /api/v1/identity-providers (Phase 4).
func (a *API) handleListIdentityProviders(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermManageIntegrations)
	if !ok {
		return
	}
	ir, ok := a.store.(IdentityProviderReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": []IdentityProviderSummary{}, "configured": false})
		return
	}
	list, err := ir.ListIdentityProviders(r.Context(), &tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list identity providers")
		return
	}
	tenant, err := a.store.GetTenant(r.Context(), tenantID)
	if err != nil || tenant == nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read the tenant")
		return
	}
	out := make([]IdentityProviderSummary, 0, len(list))
	for _, p := range list {
		if p.TenantID == nil && !p.IsTenantAllowed(tenant.Slug) { // for other tenants: nobody of this one can sign in with it
			continue
		}
		scope := "cluster"
		if p.TenantID != nil {
			scope = "tenant"
		}
		item := IdentityProviderSummary{
			ID:                p.ID,
			Scope:             scope,
			Name:              p.Name,
			DisplayName:       p.DisplayName,
			Type:              string(p.Type),
			Enabled:           true,
			EmailDomains:      p.Spec.Login.EmailDomains,
			UnapprovedDomains: p.UnapprovedDomains(),
		}
		if p.Spec.OIDC != nil {
			item.Issuer = p.Spec.OIDC.Issuer
		}
		if p.Spec.SAML != nil {
			item.EntityID = p.Spec.SAML.EntityID
			item.MetadataURL = p.Spec.SAML.MetadataURL
			item.SAMLMetadataEP = "/auth/saml/" + p.Name + "/metadata"
		}
		if sr, ok := a.store.(SCIMSummaryReader); ok && p.Spec.Provisioning.SCIM != nil {
			sum, err := sr.SCIMSummaryOf(r.Context(), tenantID, p.ID)
			if err != nil {
				problem(w, http.StatusInternalServerError, "internal", "Could not count what the identity providers sent")
				return
			}
			item.SCIM = &IdentityProviderSCIM{Endpoint: scim.Prefix + tenant.Slug + "/" + p.Name, SCIMSummary: sum}
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}
