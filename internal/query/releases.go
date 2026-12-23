package query

import (
	"context"
	"net/http"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
)

// releaseLister is the part of a store that lists an application's releases (D173).
type releaseLister interface {
	ListApplicationReleases(ctx context.Context, tenantID, appID uuid.UUID) ([]domain.ApplicationRelease, error)
}

// handleApplicationReleases is GET /api/v1/applications/{id}/releases: the tags of the application's repository that
// matched spec.releases.tags, the latest first, each with the SBOM to compare with sboms/diff. The tag patterns are
// returned too, so a client can say "no releases configured" instead of showing an empty list as if none were made.
func (a *API) handleApplicationReleases(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	appID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return
	}
	app, err := a.store.GetApplication(r.Context(), tenantID, appID)
	if err != nil || app == nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return
	}
	rl, ok := a.store.(releaseLister)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Releases need a store that keeps them")
		return
	}
	list, err := rl.ListApplicationReleases(r.Context(), tenantID, app.ID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the releases")
		return
	}
	if list == nil {
		list = []domain.ApplicationRelease{}
	}
	tags := app.ReleaseTags
	if tags == nil {
		tags = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Application uuid.UUID                   `json:"application"`
		Track       string                      `json:"track"`
		Patterns    []string                    `json:"patterns"`
		Releases    []domain.ApplicationRelease `json:"releases"`
	}{app.ID, domain.ReleaseTrack, tags, list})
}
