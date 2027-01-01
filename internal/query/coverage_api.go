package query

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// TenantCoverageReader is what GET /api/v1/coverage reads (docs/01 B6): the applications with their owners, and the
// scans each had, the same scans the compliance page reads, so the two never disagree on what was assessed.
type TenantCoverageReader interface {
	ListCoverageApplications(ctx context.Context, tenantID uuid.UUID) ([]store.ApplicationCoverageRow, error)
	RecentScans(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, since time.Time) ([]store.ScanEvidence, error)
	FamilyFindingCategories(ctx context.Context, tenantID uuid.UUID) (map[string][]string, error)
}

// TenantCoverageResponse is GET /api/v1/coverage.
type TenantCoverageResponse struct {
	WindowDays int                            `json:"window_days"`
	Required   []string                       `json:"required"`
	Items      []store.ApplicationCoverageRow `json:"items"`
}

// handleTenantCoverage handles GET /api/v1/coverage?days=30 (B6): for each application, which of the required kinds
// of scan ran in the window and which did not, with its team and on-call (B4).
func (a *API) handleTenantCoverage(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 365 {
			problem(w, http.StatusBadRequest, "validation", "days must be a whole number from 1 to 365")
			return
		}
		days = n
	}
	// A store that cannot read coverage says so: an empty list would read as "every application is covered".
	cr, ok := a.store.(TenantCoverageReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Scan coverage needs PostgreSQL")
		return
	}
	apps, err := cr.ListCoverageApplications(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read the applications")
		return
	}
	scans, err := cr.RecentScans(r.Context(), tenantID, nil, time.Now().UTC().AddDate(0, 0, -days))
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read the recent scans")
		return
	}
	fromFindings, err := cr.FamilyFindingCategories(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read what each scanner found")
		return
	}
	writeJSON(w, http.StatusOK, TenantCoverageResponse{
		WindowDays: days,
		Required:   store.RequiredCoverageCategories,
		Items:      tenantCoverage(apps, scans, a.familyCategories(r.Context(), tenantID, fromFindings)),
	})
}

// tenantCoverage fills each application's covered and missing categories from the scans in the window. A scanner
// family counts for what compliance.CategoriesOf gives it, with the tenant's own knowledge (extra) for families
// Rampart does not classify; this is the rule the compliance page and the application page use.
func tenantCoverage(apps []store.ApplicationCoverageRow, scans []store.ScanEvidence, extra map[string][]string) []store.ApplicationCoverageRow {
	covered := map[uuid.UUID]map[string]bool{}
	last := map[uuid.UUID]time.Time{}
	for _, s := range scans {
		if covered[s.App] == nil {
			covered[s.App] = map[string]bool{}
		}
		for _, cat := range compliance.CategoriesOf(s.Family, extra) {
			if cat == "secrets" {
				cat = "secret"
			}
			covered[s.App][cat] = true
		}
		if s.At.After(last[s.App]) {
			last[s.App] = s.At
		}
	}
	out := make([]store.ApplicationCoverageRow, 0, len(apps))
	for _, app := range apps {
		app.CoveredCategories, app.MissingCategories = []string{}, []string{}
		for _, req := range store.RequiredCoverageCategories {
			if covered[app.ApplicationID][req] {
				app.CoveredCategories = append(app.CoveredCategories, req)
			} else {
				app.MissingCategories = append(app.MissingCategories, req)
			}
		}
		slices.Sort(app.CoveredCategories)
		slices.Sort(app.MissingCategories)
		app.LastScanAt = nil
		if t, ok := last[app.ApplicationID]; ok {
			app.LastScanAt = &t
		}
		out = append(out, app)
	}
	return out
}
