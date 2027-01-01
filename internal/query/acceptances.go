package query

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// RiskAcceptanceBody is POST /api/v1/risk-acceptances (docs/06 section 6, docs/16 D39).
type RiskAcceptanceBody struct {
	FindingIDs         []string  `json:"findingIds"`
	Justification      string    `json:"justification"`
	ImpactStatement    string    `json:"impactStatement,omitempty"`
	Owner              string    `json:"owner,omitempty"`
	ExpiresAt          time.Time `json:"expiresAt"`
	OnExpiry           string    `json:"onExpiry,omitempty"`
	RestartSLAOnExpiry bool      `json:"restartSlaOnExpiry,omitempty"`
}

func acceptanceProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrVersionConflict):
		problem(w, http.StatusConflict, "conflict-version", "Someone else decided this risk acceptance first. Reload it.")
	default:
		triageProblem(w, err)
	}
}

func (a *API) handleRequestAcceptance(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermRequestAcceptance)
	if !ok {
		return
	}
	var body RiskAcceptanceBody
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON payload")
		return
	}
	req := domain.RiskAcceptanceRequest{
		Justification: body.Justification, ImpactStatement: body.ImpactStatement, Owner: body.Owner, ExpiresAt: body.ExpiresAt,
		OnExpiry: body.OnExpiry, RestartSLAOnExpiry: body.RestartSLAOnExpiry,
	}
	if len(body.FindingIDs) > 1000 {
		problem(w, http.StatusBadRequest, "validation", "findingIds exceeds the maximum of 1000 findings per request")
		return
	}
	seenIDs := make(map[uuid.UUID]bool, len(body.FindingIDs))
	for _, s := range body.FindingIDs {
		id, err := uuid.Parse(s)
		if err != nil || id == uuid.Nil {
			problem(w, http.StatusBadRequest, "validation", "findingIds holds a value that is not a finding id")
			return
		}
		if seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		req.FindingIDs = append(req.FindingIDs, id)
	}
	if !a.allowedOnFindings(r.Context(), tenantID, scope, domain.PermRequestAcceptance, req.FindingIDs) {
		problem(w, http.StatusForbidden, "forbidden", "Your role does not allow this on the application of at least one of these findings")
		return
	}
	if owner := strings.TrimSpace(req.Owner); owner != "" {
		email := strings.TrimPrefix(strings.ToLower(owner), "user:")
		if strings.Contains(email, "@") && !strings.HasPrefix(strings.ToLower(owner), "team:") {
			ok, merr := a.isMember(r.Context(), tenantID, email)
			if merr != nil {
				problem(w, http.StatusInternalServerError, "internal", "Failed to verify acceptance owner membership")
				return
			}
			if !ok {
				problem(w, http.StatusUnprocessableEntity, "validation", "The specified owner is not a member of this tenant")
				return
			}
		}
	}
	out, err := a.workflow().Request(r.Context(), tenantID, actorOf(user), req)
	if err != nil {
		acceptanceProblem(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (a *API) handleListAcceptances(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	status := domain.RiskAcceptanceStatus(r.URL.Query().Get("status"))
	switch status {
	case "", domain.AcceptancePending, domain.AcceptanceApproved, domain.AcceptanceRejected, domain.AcceptanceExpired, domain.AcceptanceRevoked:
	default:
		problem(w, http.StatusBadRequest, "validation", "status must be pending, approved, rejected, expired or revoked")
		return
	}
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, 500)
	}
	items, err := a.store.ListRiskAcceptances(r.Context(), tenantID, status, limit)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to list risk acceptances")
		return
	}
	if items == nil {
		items = []*domain.RiskAcceptance{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) handleGetAcceptance(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Risk acceptance not found")
		return
	}
	ra, err := a.store.GetRiskAcceptance(r.Context(), tenantID, id)
	if err != nil {
		acceptanceProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ra)
}

type decisionBody struct {
	Note string `json:"note,omitempty"`
}

// decide runs approve, reject or revoke. Approving and rejecting need a maintainer on the application of every
// finding the acceptance covers (docs/06, D48); a requester or owner may withdraw their own request.
func (a *API) decide(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		need := []domain.Permissions{domain.PermDecideAcceptance}
		if action == "revoke" { // who asked for it may take it back
			need = append(need, domain.PermRequestAcceptance)
		}
		tenantID, user, scope, ok := a.requireAny(w, r, need...)
		if !ok {
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			notFound(w, err, "Risk acceptance not found")
			return
		}
		var body decisionBody
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
		dec.DisallowUnknownFields()
		if derr := dec.Decode(&body); derr != nil && !errors.Is(derr, io.EOF) {
			problem(w, http.StatusBadRequest, "validation", "Invalid JSON request body")
			return
		} else if derr == nil {
			var extra any
			if terr := dec.Decode(&extra); !errors.Is(terr, io.EOF) {
				problem(w, http.StatusBadRequest, "validation", "Unexpected trailing data in request body")
				return
			}
		}
		svc := a.workflow()
		actor := actorOf(user)
		if action != "revoke" {
			ra, gerr := a.store.GetRiskAcceptance(r.Context(), tenantID, id)
			if gerr != nil {
				acceptanceProblem(w, gerr)
				return
			}
			if !a.maintains(r.Context(), tenantID, scope, ra) {
				detail := "Deciding this needs the maintainer role on the application of every finding it covers"
				if ra.ExceptionRef != "" {
					detail = "Deciding on an exception needs the maintainer role on the whole tenant: it also takes findings that are still to come"
				}
				problem(w, http.StatusForbidden, "forbidden", detail)
				return
			}
		}
		switch action {
		case "approve":
			out, err := svc.Approve(r.Context(), tenantID, id, actor)
			if err != nil {
				acceptanceProblem(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		case "reject":
			ra, err := svc.Reject(r.Context(), tenantID, id, actor, body.Note)
			if err != nil {
				acceptanceProblem(w, err)
				return
			}
			writeJSON(w, http.StatusOK, ra)
		case "revoke":
			// A triager may revoke only what they asked for; an admin, anything.
			ra, err := a.store.GetRiskAcceptance(r.Context(), tenantID, id)
			if err != nil {
				acceptanceProblem(w, err)
				return
			}
			if !isParty(ra, actor) && !a.maintains(r.Context(), tenantID, scope, ra) {
				problem(w, http.StatusForbidden, "forbidden", "Only a maintainer of its applications, or the person who asked for it or owns it, can revoke a risk acceptance")
				return
			}
			out, err := svc.Revoke(r.Context(), tenantID, id, actor, body.Note)
			if err != nil {
				acceptanceProblem(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		}
	}
}

// SettingsBody is PATCH /api/v1/settings: only the settings the workflow reads.
type SettingsBody struct {
	RiskAcceptanceApproval *bool `json:"riskAcceptanceApproval,omitempty"`
	RiskAcceptanceMaxDays  *int  `json:"riskAcceptanceMaxDays,omitempty"`
}

func (a *API) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	s, err := a.store.GetTenantSettings(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the settings")
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *API) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermEditSettings)
	if !ok {
		return
	}
	var body SettingsBody
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON payload")
		return
	}
	s, err := a.store.GetTenantSettings(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the settings")
		return
	}
	if body.RiskAcceptanceApproval != nil {
		s.RiskAcceptanceApproval = *body.RiskAcceptanceApproval
	}
	if body.RiskAcceptanceMaxDays != nil {
		if *body.RiskAcceptanceMaxDays < 1 || *body.RiskAcceptanceMaxDays > domain.MaxAcceptanceMaxDays {
			problem(w, http.StatusBadRequest, "validation", "riskAcceptanceMaxDays must be between 1 and "+strconv.Itoa(domain.MaxAcceptanceMaxDays))
			return
		}
		s.RiskAcceptanceMaxDays = *body.RiskAcceptanceMaxDays
	}
	if err := a.store.SaveTenantSettings(r.Context(), tenantID, s); err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to save the settings")
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = httpjson.Encode(w, v)
}

// workflow is the risk-acceptance service, with the scorer so that the SLA clock stops and starts with it.
func (a *API) workflow() *workflow.Service {
	svc := workflow.New(a.store)
	if a.scorer != nil {
		svc.SetScorer(a.scorer)
	}
	if a.router != nil {
		svc.SetNotificationRouter(a.router)
	}
	return svc
}

// isParty says whether the caller asked for an acceptance or owns it. An e-mail is the same in any case.
func isParty(ra *domain.RiskAcceptance, actor string) bool {
	return strings.EqualFold(ra.Requester, actor) || strings.EqualFold(ra.Owner, actor)
}

// maintains says whether the caller is a maintainer of all that an acceptance is about: the applications of its findings, and
// the whole tenant for one that comes from an exception, which takes any finding that matches (D231).
func (a *API) maintains(ctx context.Context, tenantID uuid.UUID, scope auth.Scope, ra *domain.RiskAcceptance) bool {
	if ra.ExceptionRef != "" {
		return scope.AllowsTenant(domain.PermDecideAcceptance)
	}
	return a.allowedOnFindings(ctx, tenantID, scope, domain.PermDecideAcceptance, ra.FindingIDs)
}

// allowedOnFindings says whether the caller holds the permission on the application of every one of the findings. A finding
// that cannot be read is not allowed: the decision would be about something the caller cannot see.
func (a *API) allowedOnFindings(ctx context.Context, tenantID uuid.UUID, scope auth.Scope, need domain.Permissions, ids []uuid.UUID) bool {
	if scope.AllowsTenant(need) {
		return true
	}
	for _, id := range ids {
		f, _, err := a.store.GetFinding(ctx, tenantID, id)
		if err != nil || f == nil || !scope.Allows(f.ApplicationID, need) {
			return false
		}
	}
	return true
}
