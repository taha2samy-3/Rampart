package query

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/httpjson"
	"rampart/internal/store"
)

const (
	inventoryAssetLimit     = 1000
	inventoryComponentLimit = 500
	inventoryComponentMax   = 2000
	applicationComponentMax = 5000 // one application is read whole; past this the answer says it is cut
)

// handleInventoryAssets is GET /api/v1/inventory: the scanned targets of the tenant with their open findings.
// The inventory page asked for it and got 404, so an uploaded and parsed SBOM never showed.
func (a *API) handleInventoryAssets(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	rd, ok := a.store.(store.InventoryReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The inventory needs PostgreSQL")
		return
	}
	assets, err := rd.ListInventoryAssets(r.Context(), tenantID, inventoryAssetLimit)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the inventory")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": assets})
}

// handleInventoryComponents is GET /api/v1/inventory/components?q=&limit=: the packages of the latest SBOM of every
// asset. total is the number that match q, which is more than components when the page is cut by limit.
func (a *API) handleInventoryComponents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	rd, ok := a.store.(store.InventoryReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The inventory needs PostgreSQL")
		return
	}
	limit := inventoryComponentLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > inventoryComponentMax {
			problem(w, http.StatusBadRequest, "validation", "limit must be between 1 and "+strconv.Itoa(inventoryComponentMax))
			return
		}
		limit = n
	}
	q := r.URL.Query().Get("q")
	if len(q) > 200 {
		problem(w, http.StatusBadRequest, "validation", "q is longer than 200 characters")
		return
	}
	appFilter := strings.TrimSpace(r.URL.Query().Get("application"))
	if appFilter == "" {
		appFilter = strings.TrimSpace(r.URL.Query().Get("app"))
	}
	components, total, err := rd.ListInventoryComponents(r.Context(), tenantID, store.ComponentQuery{Search: q, Application: appFilter, Limit: limit})
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the packages")
		return
	}
	groups, err := a.licenceGroupsFor(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the licence groups")
		return
	}
	withLicences(components, groups)
	a.markInternal(r, tenantID, components)
	writeJSON(w, http.StatusOK, map[string]any{"components": components, "total": total, "truncated": total > len(components)})
}

// handleApplicationComponents answers GET /api/v1/applications/{id}/components.
// It returns the packages of the latest SBOM of the assets belonging to this application,
// indicating whether each package has open CVEs/vulnerabilities.
func (a *API) handleApplicationComponents(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	appID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Application not found")
		return
	}
	app, err := a.store.GetApplication(r.Context(), tenantID, appID)
	if err != nil || app == nil {
		notFound(w, err, "Application not found")
		return
	}
	rd, ok := a.store.(store.InventoryReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The inventory needs PostgreSQL")
		return
	}
	out, total, err := rd.ListInventoryComponents(r.Context(), tenantID, store.ComponentQuery{Application: appID.String(), Limit: applicationComponentMax})
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read packages")
		return
	}
	groups, err := a.licenceGroupsFor(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the licence groups")
		return
	}
	withLicences(out, groups)
	a.markInternal(r, tenantID, out)
	if err := a.markNotCompared(r.Context(), tenantID, appID, out); err != nil {
		if store.Unavailable(err) {
			unavailable(w) // not "none open"
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Failed to read which advisories are loaded")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"components": out,
		"total":      total,
		"truncated":  total > len(out),
	})
}

// markNotCompared says of each package without an open vulnerability whether the built-in matcher has the advisories to compare
// it with (D259). What another analyzer or a scanner compares is not known here, so an asset that one of them looked at is left
// as it is.
func (a *API) markNotCompared(ctx context.Context, tenantID, appID uuid.UUID, rows []store.InventoryComponent) error {
	rd, ok := a.store.(interface {
		LoadedEcosystems(ctx context.Context) ([]string, error)
		AssetsComparedByOthers(ctx context.Context, tenantID, appID uuid.UUID) (map[uuid.UUID][]string, error)
	})
	if !ok || len(rows) == 0 {
		return nil
	}
	ecosystems, err := rd.LoadedEcosystems(ctx)
	if err != nil {
		return err
	}
	if ecosystems, err = a.wholeEcosystems(ctx, ecosystems); err != nil {
		return err
	}
	others, err := rd.AssetsComparedByOthers(ctx, tenantID, appID)
	if err != nil {
		return err
	}
	loaded := matcher.NewLoaded(ecosystems)
	for i := range rows {
		if rows[i].Vulnerabilities == 0 && !slices.ContainsFunc(others[rows[i].AssetID], comparesPackages) {
			rows[i].NotCompared = loaded.GapOf(domain.SBOMComponent{Purl: rows[i].Purl, Version: rows[i].Version})
		}
	}
	return nil
}

// wholeEcosystems leaves out the ecosystems that only came along with another one: the archive of Wolfi also holds some advisories
// of Chainguard, and that is not all there is. Only what a feed of the organisation's own brings cannot be told apart, so where
// there is one, every ecosystem counts.
func (a *API) wholeEcosystems(ctx context.Context, ecosystems []string) ([]string, error) {
	mirror, err := a.store.GetClusterFeedMirror(ctx)
	if err != nil {
		return nil, err
	}
	if mirror != nil && slices.ContainsFunc(mirror.Custom, func(c domain.CustomFeed) bool { return c.Format == domain.CustomFeedOSVZip }) {
		return ecosystems, nil
	}
	states, err := a.store.ListFeedStates(ctx)
	if err != nil {
		return nil, err
	}
	for _, st := range states {
		if st.Feed != enrich.SourceOSV {
			continue
		}
		if read, _ := enrich.OSVProgress(st.Cursor); len(read) > 0 {
			return slices.DeleteFunc(ecosystems, func(e string) bool {
				name, _, _ := strings.Cut(e, ":")
				_, whole := read[name]
				return !whole
			}), nil
		}
	}
	return ecosystems, nil // loaded before the feed kept a list of what it read
}

// comparesPackages says whether what completed on an asset compares packages with vulnerabilities. An SBOM only lists them.
func comparesPackages(by string) bool {
	switch by {
	case store.ComparedByExternal:
		return true
	case "cyclonedx", "spdx", "syft":
		return false
	}
	return slices.Contains(compliance.CategoriesOf(by, nil), string(domain.CategorySCA))
}

// markInternal sets Internal on each row from the tenant's internalPackages as they are now (docs/54 W7, D160): it is
// computed on read, so a pattern added to the Tenant shows on every stored SBOM at once. It is shown, not enforced, here:
// what is enforced is that an internal package is never sent to an external analyzer (internal/analysis).
func (a *API) markInternal(r *http.Request, tenantID uuid.UUID, rows []store.InventoryComponent) {
	rd, ok := a.store.(interface {
		TenantInternalPackages(ctx context.Context, tenantID uuid.UUID) ([]string, error)
	})
	if !ok || len(rows) == 0 {
		return
	}
	patterns, err := rd.TenantInternalPackages(r.Context(), tenantID)
	if err != nil {
		slog.Warn("inventory: reading the tenant's internal packages failed", "error", err)
		return
	}
	m := domain.NewInternalMatcher(patterns)
	if m.Empty() {
		return
	}
	for i := range rows {
		rows[i].Internal = m.Internal(domain.SBOMComponent{Purl: rows[i].Purl})
	}
}

// ScanComponentRequest is the request body for POST /api/v1/inventory/components/scan.
type ScanComponentRequest struct {
	Purl      string `json:"purl"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	AssetID   string `json:"asset_id,omitempty"`
	ForceSync bool   `json:"force,omitempty"`
}

// ScanComponentResponse is the response returned when an on-demand scan is initiated.
type ScanComponentResponse struct {
	Status    string    `json:"status"`
	Purl      string    `json:"purl"`
	Message   string    `json:"message"`
	ScannedAt time.Time `json:"scanned_at"`
}

// handleScanComponent is POST /api/v1/inventory/components/scan. It is not built (docs/51 step 2.12): it used to
// ignore its purl and start a full re-score of the tenant in a goroutine per request, while the screens said a scan
// of that package had started. Scanning one package is not Rampart's work (matching packages to vulnerabilities is
// the analyzers', per SBOM: POST /assets/{id}/analyze or /applications/{id}/refresh-vulnerabilities), so it answers
// 501 with the reason instead of pretending. The role check stays first, so a viewer still learns nothing more.
func (a *API) handleScanComponent(w http.ResponseWriter, r *http.Request) {
	if _, _, _, ok := a.requireAny(w, r, domain.PermAnalyze); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusNotImplemented)
	_ = httpjson.Encode(w, map[string]any{
		"type":   "https://rampart.aspm.dev/problems/not-implemented",
		"title":  "Scanning one component is not built",
		"status": http.StatusNotImplemented,
		"detail": "Rampart does not scan a single package. Vulnerabilities are matched per SBOM by the analyzers: use \"Analyse again\" on the application (or POST /api/v1/assets/{id}/analyze).",
	})
}
