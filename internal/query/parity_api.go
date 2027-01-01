package query

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"rampart/internal/componentpolicy"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// PolicyObjectReader lists cluster and tenant policies by kind (PackageRegistry, ComponentPolicy, etc.).
type PolicyObjectReader interface {
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
}

// SnapshotReader lists daily tenant/application posture snapshots (W8).
type SnapshotReader interface {
	ListSnapshots(ctx context.Context, tenantID uuid.UUID, appID *uuid.UUID, limit int) ([]store.TenantSnapshot, error)
}

// handleListRegistries handles GET /api/v1/registries (W2).
func (a *API) handleListRegistries(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	pr, ok := a.store.(PolicyObjectReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "configured": false})
		return
	}
	raw, err := pr.ListPoliciesByKind(r.Context(), tenantID, domain.PackageRegistryKind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list package registries")
		return
	}
	type item struct {
		Origin    string                     `json:"origin"`
		Namespace string                     `json:"namespace,omitempty"`
		Name      string                     `json:"name"`
		Spec      domain.PackageRegistrySpec `json:"spec"`
		Error     string                     `json:"error,omitempty"`
	}
	out := make([]item, 0, len(raw))
	for _, p := range raw {
		var sp domain.PackageRegistrySpec
		_ = json.Unmarshal(p.Spec, &sp)
		sp.URL = domain.RedactFeedURL(sp.URL)
		out = append(out, item{Origin: p.Origin, Namespace: p.Namespace, Name: p.Name, Spec: sp, Error: p.Error})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}

// handleListComponentPolicies handles GET /api/v1/component-policies (W5).
func (a *API) handleListComponentPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	pr, ok := a.store.(PolicyObjectReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "configured": false})
		return
	}
	raw, err := pr.ListPoliciesByKind(r.Context(), tenantID, componentpolicy.Kind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list component policies")
		return
	}
	type item struct {
		Origin    string               `json:"origin"`
		Namespace string               `json:"namespace,omitempty"`
		Name      string               `json:"name"`
		Spec      componentpolicy.Spec `json:"spec"`
		Error     string               `json:"error,omitempty"`
	}
	out := make([]item, 0, len(raw))
	for _, p := range raw {
		var sp componentpolicy.Spec
		_ = json.Unmarshal(p.Spec, &sp)
		out = append(out, item{Origin: p.Origin, Namespace: p.Namespace, Name: p.Name, Spec: sp, Error: p.Error})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}

// handleListSnapshots handles GET /api/v1/snapshots (W8).
func (a *API) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	sr, ok := a.store.(SnapshotReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": []store.TenantSnapshot{}, "configured": false})
		return
	}
	var appID *uuid.UUID
	if v := r.URL.Query().Get("application_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			problem(w, http.StatusBadRequest, "validation", "Invalid application_id")
			return
		}
		appID = &id
	}
	limit := 90
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 365 {
			problem(w, http.StatusBadRequest, "validation", "limit is a number of days from 1 to 365")
			return
		}
		limit = n
	}
	items, err := sr.ListSnapshots(r.Context(), tenantID, appID, limit)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list snapshots")
		return
	}
	if items == nil {
		items = []store.TenantSnapshot{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "configured": true})
}
