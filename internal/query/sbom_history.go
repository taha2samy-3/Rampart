package query

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// Component history (docs/54 W4, docs/16 D159): the SBOMs an application uploaded, what changed between two of them,
// and the life of one package across them. Read-only, viewer role, tenant row-level security, and every id is checked
// against the application in the path.

// maxPurlBaseLen bounds the purl_base a caller may ask about; a purl longer than this is not one any reader stores.
const maxPurlBaseLen = 2048

// historyApp resolves the caller, the history reader and the application of the path, or answers the error.
func (a *API) historyApp(w http.ResponseWriter, r *http.Request) (uuid.UUID, *domain.Application, store.SBOMHistoryReader, bool) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleViewer)
	if !ok {
		return uuid.Nil, nil, nil, false
	}
	rd, ok := a.store.(store.SBOMHistoryReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "SBOM history needs PostgreSQL")
		return uuid.Nil, nil, nil, false
	}
	appID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, nil, nil, false
	}
	app, err := a.store.GetApplication(r.Context(), tenantID, appID)
	if err != nil || app == nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, nil, nil, false
	}
	return tenantID, app, rd, true
}

// validTrack refuses a track name no upload could have produced, before it reaches SQL.
func validTrack(t string) bool {
	return len(t) <= 255 && !strings.ContainsAny(t, "\x00\r\n")
}

// handleApplicationSBOMs is GET /api/v1/applications/{id}/sboms?track=: the SBOMs of the application, newest first,
// on one track or on all of them.
func (a *API) handleApplicationSBOMs(w http.ResponseWriter, r *http.Request) {
	tenantID, app, rd, ok := a.historyApp(w, r)
	if !ok {
		return
	}
	track := strings.TrimSpace(r.URL.Query().Get("track"))
	if !validTrack(track) {
		problem(w, http.StatusBadRequest, "validation", "Not a track name")
		return
	}
	list, err := rd.ListApplicationSBOMs(r.Context(), tenantID, app.ID, track, store.SBOMListMax)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the SBOMs")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Application uuid.UUID `json:"application"`
		Track       string    `json:"track"`
		*store.SBOMList
	}{app.ID, track, list})
}

// handleApplicationSBOMDiff is GET /api/v1/applications/{id}/sboms/diff?from=&to=: what was added, removed, or changed
// in version or licence between two SBOMs of the application, by purl_base. An SBOM of another application, or of
// another tenant, is answered as not found.
func (a *API) handleApplicationSBOMDiff(w http.ResponseWriter, r *http.Request) {
	tenantID, app, rd, ok := a.historyApp(w, r)
	if !ok {
		return
	}
	from, err1 := uuid.Parse(r.URL.Query().Get("from"))
	to, err2 := uuid.Parse(r.URL.Query().Get("to"))
	if err1 != nil || err2 != nil {
		problem(w, http.StatusBadRequest, "validation", "from and to are the ids of two SBOMs of this application")
		return
	}
	if from == to {
		problem(w, http.StatusBadRequest, "validation", "from and to are the same SBOM")
		return
	}
	diff, err := rd.DiffApplicationSBOMs(r.Context(), tenantID, app.ID, from, to)
	if errors.Is(err, store.ErrNotFound) {
		problem(w, http.StatusNotFound, "not-found", "Both SBOMs must belong to this application")
		return
	}
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to compare the SBOMs")
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

// handleComponentHistory is GET /api/v1/applications/{id}/components/history?purl_base=&track=: when a package was
// first and last seen in the application's SBOMs, and its versions over time. The purl_base is a query parameter,
// not a path segment, because it holds slashes (pkg:maven/org.apache/commons).
func (a *API) handleComponentHistory(w http.ResponseWriter, r *http.Request) {
	tenantID, app, rd, ok := a.historyApp(w, r)
	if !ok {
		return
	}
	base := strings.TrimSpace(r.URL.Query().Get("purl_base"))
	if base == "" || len(base) > maxPurlBaseLen || strings.ContainsRune(base, 0) {
		problem(w, http.StatusBadRequest, "validation", "purl_base is a package without its version, such as pkg:npm/lodash")
		return
	}
	track := strings.TrimSpace(r.URL.Query().Get("track"))
	if !validTrack(track) {
		problem(w, http.StatusBadRequest, "validation", "Not a track name")
		return
	}
	h, err := rd.ComponentHistory(r.Context(), tenantID, app.ID, base, track)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the history of the package")
		return
	}
	writeJSON(w, http.StatusOK, h)
}
