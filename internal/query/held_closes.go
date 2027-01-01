package query

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
	"rampart/internal/store"
)

// handleListHeldCloses lists the mass-closes held for review (D22, Section 3.2).
func (a *API) handleListHeldCloses(w http.ResponseWriter, r *http.Request) {
	tenantID, _, _, ok := a.requireAny(w, r, domain.PermRead)
	if !ok {
		return
	}
	decision := r.URL.Query().Get("decision")
	items, err := a.store.ListHeldCloses(r.Context(), tenantID, decision)
	if err != nil {
		internalProblem(w, r, "The held closes could not be read", err)
		return
	}
	if items == nil {
		items = []domain.HeldClose{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, map[string]any{
		"items": items,
		"total": len(items),
	})
}

// heldCloseProblem says why a held close was not decided.
func heldCloseProblem(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrHeldCloseDecided) {
		problem(w, http.StatusConflict, "conflict", "This held close is already decided, or it is gone")
		return
	}
	internalProblem(w, r, "The held close could not be decided", err)
}

// handleConfirmHeldClose confirms a held close, closing those findings that are still open and absent (D22, Section 3.2).
func (a *API) handleConfirmHeldClose(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermDecideClose)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Held close not found")
		return
	}
	hc, err := a.store.GetHeldClose(r.Context(), tenantID, id)
	if err != nil || hc == nil {
		notFound(w, err, "Held close not found")
		return
	}
	run, err := a.store.GetIngestRun(r.Context(), tenantID, hc.IngestRunID)
	if err != nil || run == nil {
		notFound(w, err, "Ingest run not found")
		return
	}
	if !scope.Allows(run.ApplicationID, domain.PermDecideClose) {
		problem(w, http.StatusForbidden, "forbidden", "Confirming a held close requires the maintainer role on the application")
		return
	}

	actor := actorOf(user)
	closed, err := a.store.ApplyHeldClose(r.Context(), tenantID, id, actor)
	if errors.Is(err, store.ErrHeldCloseSuperseded) { // D83: a newer run of the scope decided it; nothing closed
		problem(w, http.StatusConflict, "conflict-version", err.Error())
		return
	}
	if err != nil {
		heldCloseProblem(w, r, err)
		return
	}

	if err := a.store.RecordAudit(r.Context(), auth.AuditEvent{
		TenantID:     tenantID,
		Actor:        actor,
		Action:       "POST /api/v1/held-closes/{id}/confirm",
		ResourceType: "held_close",
		ResourceID:   id.String(),
		Detail: map[string]any{
			"closed": closed,
			"run_id": hc.IngestRunID.String(),
		},
	}); err != nil {
		slog.Error("held_close: failed to record confirm audit event", "id", id, "error", err)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, map[string]any{
		"id":       id,
		"decision": domain.HeldCloseDecisionConfirmed,
		"closed":   closed,
	})
}

// handleDiscardHeldClose discards a held close without closing any findings (D22, Section 3.2).
func (a *API) handleDiscardHeldClose(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermDecideClose)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Held close not found")
		return
	}
	hc, err := a.store.GetHeldClose(r.Context(), tenantID, id)
	if err != nil || hc == nil {
		notFound(w, err, "Held close not found")
		return
	}
	run, err := a.store.GetIngestRun(r.Context(), tenantID, hc.IngestRunID)
	if err != nil || run == nil {
		notFound(w, err, "Ingest run not found")
		return
	}
	if !scope.Allows(run.ApplicationID, domain.PermDecideClose) {
		problem(w, http.StatusForbidden, "forbidden", "Discarding a held close requires the maintainer role on the application")
		return
	}

	actor := actorOf(user)
	if err := a.store.DecideHeldClose(r.Context(), tenantID, id, domain.HeldCloseDecisionDiscarded, actor); err != nil {
		heldCloseProblem(w, r, err)
		return
	}

	if err := a.store.RecordAudit(r.Context(), auth.AuditEvent{
		TenantID:     tenantID,
		Actor:        actor,
		Action:       "POST /api/v1/held-closes/{id}/discard",
		ResourceType: "held_close",
		ResourceID:   id.String(),
		Detail: map[string]any{
			"run_id": hc.IngestRunID.String(),
		},
	}); err != nil {
		slog.Error("held_close: failed to record discard audit event", "id", id, "error", err)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, map[string]any{
		"id":       id,
		"decision": domain.HeldCloseDecisionDiscarded,
	})
}
