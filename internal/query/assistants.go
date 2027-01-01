package query

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

type assistantStore interface {
	ListAssistants(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID) ([]domain.Assistant, error)
	DisconnectAssistant(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) error
}

// AssistantsResponse is the assistants that are connected (D242).
type AssistantsResponse struct {
	// URL is what an assistant is given to connect; absent when the server does not let any connect.
	URL string `json:"url,omitempty"`
	// Everyone says that the list has everybody's, and not only the caller's own.
	Everyone bool               `json:"everyone"`
	Items    []domain.Assistant `json:"items"`
}

// SetAssistantURL tells the API where assistants connect.
func (a *API) SetAssistantURL(u string) { a.assistantURL = u }

// assistants says whose assistants the caller may see and disconnect: an administrator everybody's, everyone else their own.
func (a *API) assistants(w http.ResponseWriter, r *http.Request) (st assistantStore, tenantID uuid.UUID, own *uuid.UUID, ok bool) {
	tenantID, user, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return nil, tenantID, nil, false
	}
	st, ok = a.store.(assistantStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Assistants need PostgreSQL")
		return nil, tenantID, nil, false
	}
	return st, tenantID, a.ownOnly(r.Context(), tenantID, user), true
}

// ownOnly is nil for an administrator, who sees what everybody has, and the caller for everyone else.
func (a *API) ownOnly(ctx context.Context, tenantID uuid.UUID, user *auth.ContextUser) *uuid.UUID {
	if user.Role.Permissions().Has(domain.PermAdminister) || a.scopeOf(ctx, tenantID, user).AllowsTenant(domain.PermAdminister) {
		return nil
	}
	person := user.Person()
	return &person
}

// handleListAssistants handles GET /api/v1/assistants.
func (a *API) handleListAssistants(w http.ResponseWriter, r *http.Request) {
	st, tenantID, own, ok := a.assistants(w, r)
	if !ok {
		return
	}
	items, err := st.ListAssistants(r.Context(), tenantID, own)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the assistants")
		return
	}
	writeJSON(w, http.StatusOK, AssistantsResponse{URL: a.assistantURL, Everyone: own == nil, Items: append([]domain.Assistant{}, items...)})
}

// handleDisconnectAssistant handles DELETE /api/v1/assistants/{id}: its tokens are good for nothing from then on.
func (a *API) handleDisconnectAssistant(w http.ResponseWriter, r *http.Request) {
	st, tenantID, own, ok := a.assistants(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err == nil {
		err = st.DisconnectAssistant(r.Context(), tenantID, id, own)
	} else {
		err = store.ErrNotFound
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "not-found", "Assistant not found")
	case err != nil:
		problem(w, http.StatusInternalServerError, "internal", "Could not disconnect the assistant")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
