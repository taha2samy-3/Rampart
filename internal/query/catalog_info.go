package query

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// catalogEntityStore keeps the Backstage entity of an application (D193). PostgreSQL has it.
type catalogEntityStore interface {
	SaveApplicationCatalogEntity(ctx context.Context, tenantID, appID uuid.UUID, content string, e *domain.CatalogEntity, by string) error
	GetApplicationCatalogEntity(ctx context.Context, tenantID, appID uuid.UUID) (*store.ApplicationCatalogEntity, error)
}

// CatalogInfoResponse is GET and PUT /api/v1/applications/{id}/catalog-info.
type CatalogInfoResponse struct {
	Content string `json:"content"`
	// Entity is the one that describes the application; absent when no file is stored.
	Entity *domain.CatalogEntity `json:"entity,omitempty"`
	// Entities are the owned entities of the file, so a caller can name another one.
	Entities []domain.CatalogEntity `json:"entities"`
	// Team is the application's team as Rampart shows it: the resource's, else the entity's owner; TeamSource says which.
	Team       string `json:"team,omitempty"`
	TeamSource string `json:"team_source,omitempty"`
	// OnCall and Labels are what the Application resource states next to the team (D176).
	OnCall    string            `json:"on_call,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	UpdatedBy string            `json:"updated_by,omitempty"`
	UpdatedAt *time.Time        `json:"updated_at,omitempty"`
}

// catalogInfoRequest is the body of PUT. An empty content removes the entity; entity names one when the file
// describes several.
type catalogInfoRequest struct {
	Content *string `json:"content"`
	Entity  string  `json:"entity,omitempty"`
}

// effectiveTeam is the team Rampart shows: the resource's own, which a catalog never replaces (D176), else the owner.
func effectiveTeam(resourceTeam string, e *domain.CatalogEntity) (string, string) {
	switch {
	case resourceTeam != "":
		return resourceTeam, "resource"
	case e != nil:
		return e.Owner, "backstage"
	}
	return "", ""
}

func (a *API) catalogInfoApp(w http.ResponseWriter, r *http.Request, need domain.Permissions) (uuid.UUID, *domain.Application, *auth.ContextUser, catalogEntityStore, bool) {
	tenantID, user, scope, ok := a.requireAny(w, r, need)
	if !ok {
		return uuid.Nil, nil, nil, nil, false
	}
	appID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, nil, nil, nil, false
	}
	if !scope.Allows(appID, need) {
		refuse(w, need, " on this application")
		return uuid.Nil, nil, nil, nil, false
	}
	app, err := a.store.GetApplication(r.Context(), tenantID, appID)
	if err != nil || app == nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, nil, nil, nil, false
	}
	cs, ok := a.store.(catalogEntityStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Backstage ownership needs PostgreSQL")
		return uuid.Nil, nil, nil, nil, false
	}
	return tenantID, app, user, cs, true
}

func catalogInfoResponse(app *domain.Application, stored *store.ApplicationCatalogEntity) CatalogInfoResponse {
	out := CatalogInfoResponse{Entities: []domain.CatalogEntity{}, OnCall: app.OnCall, Labels: app.Labels}
	if stored != nil {
		e := stored.Entity
		if all, err := domain.ParseCatalogInfo(stored.Content); err == nil {
			out.Entities = append(out.Entities, all...)
			for _, x := range all {
				if x.Ref == e.Ref {
					e = x // the full entity: kind, name and type come from the file
				}
			}
		}
		out.Content, out.Entity, out.UpdatedBy, out.UpdatedAt = stored.Content, &e, stored.UpdatedBy, &stored.UpdatedAt
	}
	out.Team, out.TeamSource = effectiveTeam(app.Team, out.Entity)
	return out
}

// handleGetCatalogInfo is GET /api/v1/applications/{id}/catalog-info: the stored file, its entity, and the team.
func (a *API) handleGetCatalogInfo(w http.ResponseWriter, r *http.Request) {
	tenantID, app, _, cs, ok := a.catalogInfoApp(w, r, domain.PermRead)
	if !ok {
		return
	}
	stored, err := cs.GetApplicationCatalogEntity(r.Context(), tenantID, app.ID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the catalog entity")
		return
	}
	writeJSON(w, http.StatusOK, catalogInfoResponse(app, stored))
}

// handlePutCatalogInfo is PUT /api/v1/applications/{id}/catalog-info: CI sends the repository's catalog-info.yaml.
// Rampart picks the entity that describes the application and keeps its owner; a file that breaks Backstage's rules,
// or that describes several entities none of which is clearly this application, is refused with the reason.
func (a *API) handlePutCatalogInfo(w http.ResponseWriter, r *http.Request) {
	tenantID, app, user, cs, ok := a.catalogInfoApp(w, r, domain.PermEditApplication)
	if !ok {
		return
	}
	var req catalogInfoRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*domain.MaxCatalogInfoBytes+(64<<10)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "validation", "The body is not a valid catalog-info update: "+err.Error())
		return
	}
	if req.Content == nil {
		problem(w, http.StatusBadRequest, "validation", `The body needs "content": the catalog-info.yaml file, or "" to remove it`)
		return
	}
	content := *req.Content
	if len(content) >= domain.MaxCatalogInfoBytes {
		problem(w, http.StatusRequestEntityTooLarge, "too-large", "A catalog-info.yaml must be under 1 MiB")
		return
	}
	if strings.ContainsRune(content, 0) {
		problem(w, http.StatusBadRequest, "validation", "A catalog-info.yaml is text: it cannot hold a NUL character")
		return
	}
	var chosen *domain.CatalogEntity
	if content != "" {
		all, err := domain.ParseCatalogInfo(content)
		if err == nil {
			var e domain.CatalogEntity
			if e, err = domain.ChooseCatalogEntity(all, req.Entity, app.Slug); err == nil {
				chosen = &e
			}
		}
		if err != nil {
			if errors.Is(err, domain.ErrCatalogInfo) {
				problem(w, http.StatusUnprocessableEntity, "validation", err.Error())
			} else {
				problem(w, http.StatusInternalServerError, "internal", "Failed to read the file")
			}
			return
		}
	}
	if err := cs.SaveApplicationCatalogEntity(r.Context(), tenantID, app.ID, content, chosen, actorOf(user)); err != nil {
		if errors.Is(err, store.ErrNotFound) { // removed while the request ran
			problem(w, http.StatusNotFound, "not-found", "Application not found")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Failed to store the catalog entity")
		return
	}
	stored, err := cs.GetApplicationCatalogEntity(r.Context(), tenantID, app.ID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the catalog entity back")
		return
	}
	writeJSON(w, http.StatusOK, catalogInfoResponse(app, stored))
}
