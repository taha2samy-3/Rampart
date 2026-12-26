package query

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// ownershipStore keeps who assigns an application's findings (D264). PostgreSQL has it.
type ownershipStore interface {
	codeownersStore
	GetApplicationOwnership(ctx context.Context, tenantID, appID uuid.UUID) (store.ApplicationOwnership, error)
	UpdateApplicationOwnership(ctx context.Context, tenantID, appID uuid.UUID, p store.ApplicationOwnershipPatch) error
}

// OwnershipResponse is GET and PATCH /api/v1/applications/{id}/ownership.
type OwnershipResponse struct {
	store.ApplicationOwnership
	Applied *store.CodeownersApplied `json:"applied,omitempty"` // PATCH only: what it changed on the findings
}

// ownershipRequest is the body of PATCH; what is absent stays.
type ownershipRequest struct {
	FromCodeowners *bool   `json:"from_codeowners,omitempty"`
	AssignedTeam   *string `json:"assigned_team,omitempty"` // "" gives the choice back to the resource or the catalog
}

// handleGetOwnership is GET /api/v1/applications/{id}/ownership.
func (a *API) handleGetOwnership(w http.ResponseWriter, r *http.Request) {
	tenantID, appID, _, cs, ok := a.codeownersApp(w, r, domain.PermRead)
	if !ok {
		return
	}
	os, ok := cs.(ownershipStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Assigning teams needs PostgreSQL")
		return
	}
	o, err := os.GetApplicationOwnership(r.Context(), tenantID, appID)
	if err != nil {
		notFoundOr(w, err, "Failed to read who assigns the findings")
		return
	}
	writeJSON(w, http.StatusOK, OwnershipResponse{ApplicationOwnership: o})
}

// handlePatchOwnership is PATCH /api/v1/applications/{id}/ownership: whether the CODEOWNERS file assigns the findings of
// the application, and the team that has those the file does not name a team for. It is applied at once.
func (a *API) handlePatchOwnership(w http.ResponseWriter, r *http.Request) {
	tenantID, appID, user, cs, ok := a.codeownersApp(w, r, domain.PermEditApplication)
	if !ok {
		return
	}
	os, ok := cs.(ownershipStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Assigning teams needs PostgreSQL")
		return
	}
	var req ownershipRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "validation", "The body is not a valid ownership change: "+err.Error())
		return
	}
	if req.FromCodeowners == nil && req.AssignedTeam == nil {
		problem(w, http.StatusBadRequest, "validation", "Give from_codeowners, assigned_team, or both")
		return
	}
	if req.AssignedTeam != nil {
		team := strings.TrimSpace(*req.AssignedTeam)
		if err := domain.ValidTeam(team); err != nil {
			problem(w, http.StatusBadRequest, "validation", err.Error())
			return
		}
		req.AssignedTeam = &team
	}
	if err := os.UpdateApplicationOwnership(r.Context(), tenantID, appID, store.ApplicationOwnershipPatch{
		FromCodeowners: req.FromCodeowners, AssignedTeam: req.AssignedTeam, By: actorOf(user)}); err != nil {
		notFoundOr(w, err, "Failed to store the change")
		return
	}
	applied, err := os.ApplyApplicationCodeowners(r.Context(), tenantID, appID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "The change is stored, but applying it to the findings failed; the next scan applies it")
		return
	}
	o, err := os.GetApplicationOwnership(r.Context(), tenantID, appID)
	if err != nil {
		notFoundOr(w, err, "The change is stored, but reading it back failed")
		return
	}
	writeJSON(w, http.StatusOK, OwnershipResponse{ApplicationOwnership: o, Applied: &applied})
}

// notFoundOr answers 404 for an application removed while the request ran, else 500 with the text.
func notFoundOr(w http.ResponseWriter, err error, text string) {
	if errors.Is(err, store.ErrNotFound) {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return
	}
	problem(w, http.StatusInternalServerError, "internal", text)
}

// TeamsResponse is GET /api/v1/teams.
type TeamsResponse struct {
	Teams []store.TeamCount `json:"teams"`
}

// handleTeams is GET /api/v1/teams: the names of teams on findings and applications, for the menus that choose one.
func (a *API) handleTeams(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	ts, ok := a.store.(interface {
		Teams(ctx context.Context, tenantID uuid.UUID) ([]store.TeamCount, error)
	})
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Teams need PostgreSQL")
		return
	}
	teams, err := ts.Teams(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the teams")
		return
	}
	writeJSON(w, http.StatusOK, TeamsResponse{Teams: teams})
}
