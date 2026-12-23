package query

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"

	"github.com/google/uuid"

	"rampart/internal/automation"
	"rampart/internal/domain"
)

// automationReader reads the automation policies and their results (D228).
type automationReader interface {
	PolicyObjectReader
	AutomationResults(ctx context.Context, tenantID uuid.UUID) (map[string]automation.Results, error)
	ListAutomationMatches(ctx context.Context, tenantID uuid.UUID, ref, outcome string, after *automation.Position, limit int) ([]automation.MatchedFinding, error)
}

// AutomationPolicyItem is an automation policy with what it did so far.
type AutomationPolicyItem struct {
	Origin    string `json:"origin"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Ref names the policy in the timeline of a finding and in the list of its matches.
	Ref     string             `json:"ref"`
	InForce bool               `json:"in_force"` // false when no valid spec was ever applied
	Spec    automation.Spec    `json:"spec"`
	Results automation.Results `json:"results"`
	Error   string             `json:"error,omitempty"`
}

// AutomationMatchesResponse is a page of the findings that a policy matched.
type AutomationMatchesResponse struct {
	Items      []automation.MatchedFinding `json:"items"`
	NextCursor string                      `json:"next_cursor,omitempty"`
}

// handleListAutomationPolicies handles GET /api/v1/automation-policies.
func (a *API) handleListAutomationPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	out := []AutomationPolicyItem{}
	st, ok := a.store.(automationReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": false})
		return
	}
	raw, err := st.ListPoliciesByKind(r.Context(), tenantID, automation.Kind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list automation policies")
		return
	}
	results, err := st.AutomationResults(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read the results of the automation policies")
		return
	}
	for _, p := range raw {
		it := AutomationPolicyItem{Origin: p.Origin, Namespace: p.Namespace, Name: p.Name, Ref: automation.Ref(p.Origin, p.Namespace, p.Name), InForce: p.InForce, Error: p.Error}
		if parsed, err := automation.Parse(p.Spec); err == nil {
			it.Spec = parsed.Spec // with its defaults
		} else {
			_ = json.Unmarshal(p.Spec, &it.Spec)
			if it.Error == "" {
				it.Error, it.InForce = err.Error(), false // accepted by another version: it does not run
			}
		}
		it.Results = results[it.Ref]
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}

// handleListAutomationMatches handles GET /api/v1/automation-policies/matches: the findings that one policy matched,
// newest first. The policy is a parameter because its reference holds a slash.
func (a *API) handleListAutomationMatches(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	ref, outcome := q.Get("policy"), q.Get("outcome")
	if ref == "" {
		problem(w, http.StatusBadRequest, "validation", "policy is required: the ref of an automation policy")
		return
	}
	if outcome != "" && !slices.Contains(automation.Outcomes, outcome) {
		problem(w, http.StatusBadRequest, "validation", "outcome is not one of the outcomes of a match")
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			problem(w, http.StatusBadRequest, "validation", "limit is a number from 1 to 200")
			return
		}
		limit = n
	}
	var after *automation.Position
	if c := q.Get("cursor"); c != "" { // only a position: the tenant comes from the session
		b, err := base64.RawURLEncoding.DecodeString(c)
		if err != nil || json.Unmarshal(b, &after) != nil || after == nil || after.At.IsZero() {
			problem(w, http.StatusBadRequest, "validation", "The cursor is not valid")
			return
		}
	}
	resp := AutomationMatchesResponse{Items: []automation.MatchedFinding{}}
	if st, ok := a.store.(automationReader); ok {
		rows, err := st.ListAutomationMatches(r.Context(), tenantID, ref, outcome, after, limit+1)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Could not list the matches of the policy")
			return
		}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[limit-1]
			b, _ := json.Marshal(automation.Position{At: last.MatchedAt, FindingID: last.FindingID})
			resp.NextCursor = base64.RawURLEncoding.EncodeToString(b)
		}
		resp.Items = rows
	}
	writeJSON(w, http.StatusOK, resp)
}
