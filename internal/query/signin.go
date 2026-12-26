package query

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

type signInStore interface {
	ListSignIns(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID, idle time.Duration) ([]domain.SignIn, int, error)
	EndSignIn(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) (string, error)
	ListAccessTokens(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID) ([]domain.AccessToken, int, error)
	EndAccessToken(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) (string, error)
}

// SignInsResponse is the browser sessions that are open (D268), the one used last first.
type SignInsResponse struct {
	// Everyone says that the list has everybody's, and not only the caller's own.
	Everyone bool            `json:"everyone"`
	Total    int             `json:"total"` // of these the list holds at most 500
	Items    []domain.SignIn `json:"items"`
}

// AccessTokensResponse is the API tokens that are good now (D268): people's first, then the pipelines'.
type AccessTokensResponse struct {
	Everyone bool                 `json:"everyone"`
	Total    int                  `json:"total"`
	Items    []domain.AccessToken `json:"items"`
}

// signIns says whose sessions and tokens the caller may see and end: an administrator everybody's, everyone else their own.
func (a *API) signIns(w http.ResponseWriter, r *http.Request) (st signInStore, tenantID uuid.UUID, user *auth.ContextUser, own *uuid.UUID, ok bool) {
	tenantID, user, ok = a.requireRole(w, r, domain.PermRead)
	if !ok {
		return nil, tenantID, nil, nil, false
	}
	st, ok = a.store.(signInStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The list of sessions and tokens needs PostgreSQL")
		return nil, tenantID, nil, nil, false
	}
	return st, tenantID, user, a.ownOnly(r.Context(), tenantID, user), true
}

// handleListSignIns handles GET /api/v1/sessions.
func (a *API) handleListSignIns(w http.ResponseWriter, r *http.Request) {
	st, tenantID, user, own, ok := a.signIns(w, r)
	if !ok {
		return
	}
	items, total, err := st.ListSignIns(r.Context(), tenantID, own, a.authn.SessionIdle())
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the sessions")
		return
	}
	for i := range items {
		items[i].Current = items[i].ID == user.SessionID
	}
	writeJSON(w, http.StatusOK, SignInsResponse{Everyone: own == nil, Total: total, Items: items})
}

// handleListAccessTokens handles GET /api/v1/tokens.
func (a *API) handleListAccessTokens(w http.ResponseWriter, r *http.Request) {
	st, tenantID, user, own, ok := a.signIns(w, r)
	if !ok {
		return
	}
	items, total, err := st.ListAccessTokens(r.Context(), tenantID, own)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the tokens")
		return
	}
	for i := range items {
		items[i].Current = items[i].ID == user.TokenID
	}
	writeJSON(w, http.StatusOK, AccessTokensResponse{Everyone: own == nil, Total: total, Items: items})
}

// handleEndSignIn handles DELETE /api/v1/sessions/{id}.
func (a *API) handleEndSignIn(w http.ResponseWriter, r *http.Request) {
	st, tenantID, user, own, ok := a.signIns(w, r)
	if ok {
		a.endOne(w, r, tenantID, user, own, "session", r.PathValue("id"), st.EndSignIn)
	}
}

// handleEndAccessToken handles DELETE /api/v1/tokens/{id}.
func (a *API) handleEndAccessToken(w http.ResponseWriter, r *http.Request) {
	st, tenantID, user, own, ok := a.signIns(w, r)
	if ok {
		a.endOne(w, r, tenantID, user, own, "token", r.PathValue("id"), st.EndAccessToken)
	}
}

// handleEndCurrentToken handles DELETE /api/v1/tokens/current. Whoever holds a person's token may end it.
func (a *API) handleEndCurrentToken(w http.ResponseWriter, r *http.Request) {
	user, err := a.authn.AuthenticateRequest(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Sign in, or send a token")
		return
	}
	st, ok := a.store.(signInStore)
	switch {
	case !ok:
		problem(w, http.StatusNotImplemented, "unsupported", "Ending a token needs PostgreSQL")
	case user.TokenID == uuid.Nil:
		problem(w, http.StatusBadRequest, "validation", "This request has no token. A browser signs out with POST /auth/logout.")
	default:
		a.endOne(w, r, user.TenantID, user, nil, "token", user.TokenID.String(), st.EndAccessToken)
	}
}

func (a *API) endOne(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, user *auth.ContextUser, own *uuid.UUID, what, rawID string,
	end func(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) (string, error)) {
	whose := ""
	id, err := uuid.Parse(rawID)
	if err == nil {
		whose, err = end(r.Context(), tenantID, id, own)
	} else {
		err = store.ErrNotFound
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "not-found", "It was not found, or it ended already")
	case err != nil:
		problem(w, http.StatusInternalServerError, "internal", "Could not end the "+what)
	default:
		// The row is gone, so the log says whose it was.
		_ = a.store.RecordAudit(r.Context(), auth.AuditEvent{TenantID: tenantID, Actor: actorOf(user), Action: what + ".end", ResourceType: what, ResourceID: id.String(),
			Detail: map[string]any{"of": whose}})
		w.WriteHeader(http.StatusNoContent)
	}
}
