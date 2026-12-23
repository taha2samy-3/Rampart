package query

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/exception"
)

// exceptionReader reads the exceptions and how far the server is with each (D231).
type exceptionReader interface {
	PolicyObjectReader
	ExceptionStates(ctx context.Context, tenantID uuid.UUID) ([]exception.State, error)
}

// Statuses of an exception that has no risk acceptance.
const (
	exceptionWaiting = "waiting" // the server has not looked at what it says yet
	exceptionRefused = "refused" // something stands in the way, and the problem says what
	exceptionInvalid = "invalid" // no valid spec was ever applied
)

// ExceptionItem is an exception with what became of it.
type ExceptionItem struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Ref names the exception in the timeline of a finding and in its risk acceptance.
	Ref string `json:"ref"`
	// Status is that of its risk acceptance (pending, approved, rejected, expired, revoked), or waiting, refused or invalid.
	Status       string         `json:"status"`
	Spec         exception.Spec `json:"spec"`
	AcceptanceID *uuid.UUID     `json:"acceptance_id,omitempty"`
	// Findings is how many findings it names: those it would accept while it waits for approval, and those it accepted since.
	Findings int `json:"findings"`
	// Held is how many findings it holds accepted now.
	Held         int        `json:"held"`
	Approver     string     `json:"approver,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	CheckedAt    *time.Time `json:"checked_at,omitempty"`
	Problem      string     `json:"problem,omitempty"`
	// Error is why the last change of the resource was refused. What it said before stays in force.
	Error string `json:"error,omitempty"`
}

// handleListExceptions handles GET /api/v1/exceptions.
func (a *API) handleListExceptions(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	out := []ExceptionItem{}
	st, ok := a.store.(exceptionReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": false})
		return
	}
	raw, err := st.ListPoliciesByKind(r.Context(), tenantID, exception.Kind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the exceptions")
		return
	}
	states, err := st.ExceptionStates(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read what became of the exceptions")
		return
	}
	byRef := make(map[string]exception.State, len(states))
	for _, s := range states {
		byRef[s.Ref()] = s
	}
	for _, p := range raw {
		out = append(out, exceptionItem(p, byRef[exception.Ref(p.Namespace, p.Name)]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}

func exceptionItem(p domain.StoredPolicyObject, s exception.State) ExceptionItem {
	it := ExceptionItem{Namespace: p.Namespace, Name: p.Name, Ref: exception.Ref(p.Namespace, p.Name), Status: exceptionInvalid, Error: p.Error}
	e, err := exception.Parse(p.Spec)
	if err != nil {
		_ = json.Unmarshal(p.Spec, &it.Spec)
		if it.Error == "" {
			it.Error = err.Error() // accepted by another version
		}
		return it
	}
	it.Spec = e.Spec // with its defaults
	if !p.InForce {
		return it
	}
	it.Status = exceptionWaiting
	if s.SpecHash != e.Hash() {
		return it
	}
	it.CheckedAt, it.Problem = s.CheckedAt, s.Problem
	if s.AcceptanceID == nil {
		it.Status = exceptionRefused
		return it
	}
	it.Status, it.AcceptanceID, it.Findings, it.Held = string(s.Status), s.AcceptanceID, s.Findings, s.Held
	it.Approver, it.DecisionNote, it.DecidedAt = s.Approver, s.DecisionNote, s.DecidedAt
	return it
}
