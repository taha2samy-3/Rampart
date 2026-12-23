package query

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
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
}

// handleListIdentityProviders handles GET /api/v1/identity-providers (Phase 4).
func (a *API) handleListIdentityProviders(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleAdmin)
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
	out := make([]IdentityProviderSummary, 0, len(list))
	for _, p := range list {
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
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}
