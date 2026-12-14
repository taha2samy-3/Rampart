package query

import (
	"context"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/store"
)

// TenantCoverageReader lists scan coverage gaps across all applications in a tenant (docs/01 B6).
type TenantCoverageReader interface {
	ListTenantCoverage(ctx context.Context, tenantID uuid.UUID, windowDays int) ([]store.ApplicationCoverageRow, error)
}

// handleTenantCoverage handles GET /api/v1/coverage?days=30 (B6).
func (a *API) handleTenantCoverage(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 365 {
			days = n
		}
	}
	cr, ok := a.store.(TenantCoverageReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"window_days": days,
			"required":    store.RequiredCoverageCategories,
			"items":       []store.ApplicationCoverageRow{},
		})
		return
	}
	items, err := cr.ListTenantCoverage(r.Context(), tenantID, days)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not compute tenant scan coverage")
		return
	}
	if items == nil {
		items = []store.ApplicationCoverageRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"window_days": days,
		"required":    store.RequiredCoverageCategories,
		"items":       items,
	})
}
