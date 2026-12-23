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

// codeownersStore keeps an application's CODEOWNERS file and applies it to its findings (D186). PostgreSQL has it.
type codeownersStore interface {
	SaveApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID, content, by string) error
	GetApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (*store.ApplicationCodeowners, error)
	ApplyApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (store.CodeownersApplied, error)
}

// CodeownersRule is one valid line of the file, as Rampart read it.
type CodeownersRule struct {
	Line    int      `json:"line"`
	Pattern string   `json:"pattern"`
	Owners  []string `json:"owners"` // empty: the line removes ownership from what it matches
}

// CodeownersResponse is GET and PUT /api/v1/applications/{id}/codeowners.
type CodeownersResponse struct {
	Content      string                   `json:"content"`
	UpdatedBy    string                   `json:"updated_by,omitempty"`
	UpdatedAt    *time.Time               `json:"updated_at,omitempty"`
	Rules        []CodeownersRule         `json:"rules"`
	InvalidLines []int                    `json:"invalid_lines"`     // lines GitHub would skip too
	Applied      *store.CodeownersApplied `json:"applied,omitempty"` // PUT only: what applying the file changed
}

// codeownersRequest is the body of PUT. An empty content removes the file.
type codeownersRequest struct {
	Content *string `json:"content"`
}

func codeownersResponse(content string) CodeownersResponse {
	file := domain.ParseCodeowners(content)
	out := CodeownersResponse{Content: content, Rules: []CodeownersRule{}, InvalidLines: file.Invalid}
	if out.InvalidLines == nil {
		out.InvalidLines = []int{}
	}
	for _, r := range file.Rules() {
		owners := r.Owners
		if owners == nil {
			owners = []string{}
		}
		out.Rules = append(out.Rules, CodeownersRule{Line: r.Line, Pattern: r.Pattern, Owners: owners})
	}
	return out
}

// codeownersApp checks the role, the application and the store, for both methods.
func (a *API) codeownersApp(w http.ResponseWriter, r *http.Request, min auth.Role) (uuid.UUID, uuid.UUID, *auth.ContextUser, codeownersStore, bool) {
	tenantID, user, scope, ok := a.requireAny(w, r, min)
	if !ok {
		return uuid.Nil, uuid.Nil, nil, nil, false
	}
	appID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, uuid.Nil, nil, nil, false
	}
	if !scope.allows(appID, min) {
		problem(w, http.StatusForbidden, "forbidden", "Your role does not allow this on this application: it needs "+string(min))
		return uuid.Nil, uuid.Nil, nil, nil, false
	}
	app, err := a.store.GetApplication(r.Context(), tenantID, appID)
	if err != nil || app == nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, uuid.Nil, nil, nil, false
	}
	cs, ok := a.store.(codeownersStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "CODEOWNERS needs PostgreSQL")
		return uuid.Nil, uuid.Nil, nil, nil, false
	}
	return tenantID, app.ID, user, cs, true
}

// handleGetCodeowners is GET /api/v1/applications/{id}/codeowners: the stored file and how Rampart reads it.
func (a *API) handleGetCodeowners(w http.ResponseWriter, r *http.Request) {
	tenantID, appID, _, cs, ok := a.codeownersApp(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	stored, err := cs.GetApplicationCodeowners(r.Context(), tenantID, appID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the CODEOWNERS file")
		return
	}
	if stored == nil {
		writeJSON(w, http.StatusOK, codeownersResponse(""))
		return
	}
	out := codeownersResponse(stored.Content)
	out.UpdatedBy, out.UpdatedAt = stored.UpdatedBy, &stored.UpdatedAt
	writeJSON(w, http.StatusOK, out)
}

// handlePutCodeowners is PUT /api/v1/applications/{id}/codeowners: CI sends the default branch's CODEOWNERS file;
// Rampart stores it and applies it to the application's findings at once. Lines GitHub would skip are reported, not
// refused, as GitHub does.
func (a *API) handlePutCodeowners(w http.ResponseWriter, r *http.Request) {
	tenantID, appID, user, cs, ok := a.codeownersApp(w, r, auth.RoleMaintainer)
	if !ok {
		return
	}
	var req codeownersRequest
	// JSON escaping can make the body longer than the file: allow for it, then check the file itself.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*domain.MaxCodeownersBytes+(64<<10)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "validation", "The body is not a valid CODEOWNERS update: "+err.Error())
		return
	}
	if req.Content == nil {
		problem(w, http.StatusBadRequest, "validation", `The body needs "content": the CODEOWNERS file, or "" to remove it`)
		return
	}
	content := *req.Content
	if len(content) >= domain.MaxCodeownersBytes {
		problem(w, http.StatusRequestEntityTooLarge, "too-large", "A CODEOWNERS file must be under 3 MB, as on GitHub")
		return
	}
	if strings.ContainsRune(content, 0) {
		problem(w, http.StatusBadRequest, "validation", "A CODEOWNERS file is text: it cannot hold a NUL character")
		return
	}
	if err := cs.SaveApplicationCodeowners(r.Context(), tenantID, appID, content, actorOf(user)); err != nil {
		if errors.Is(err, store.ErrNotFound) { // removed while the request ran
			problem(w, http.StatusNotFound, "not-found", "Application not found")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Failed to store the CODEOWNERS file")
		return
	}
	applied, err := cs.ApplyApplicationCodeowners(r.Context(), tenantID, appID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "The file is stored, but applying it to the findings failed; the next scan applies it")
		return
	}
	out := codeownersResponse(content)
	if content != "" {
		now := time.Now().UTC()
		out.UpdatedBy, out.UpdatedAt = actorOf(user), &now
	}
	out.Applied = &applied
	writeJSON(w, http.StatusOK, out)
}
