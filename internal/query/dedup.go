package query

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"rampart/internal/automation"
	"rampart/internal/crosstool"
	"rampart/internal/domain"
	"rampart/internal/workflow"
)

// dedupReader reads the dedup policies and what they set aside (D237).
type dedupReader interface {
	PolicyObjectReader
	CountSetAside(ctx context.Context, tenantID uuid.UUID) (int, error)
}

// DedupPolicyItem is a DedupPolicy of the tenant, or a ClusterDedupPolicy.
type DedupPolicyItem struct {
	Origin    string `json:"origin"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Ref       string `json:"ref"`
	// Decides is true for the one policy that is used: the tenant's own before the cluster's, the first by name.
	Decides bool                `json:"decides"`
	Spec    crosstool.CrossTool `json:"cross_tool"`
	Error   string              `json:"error,omitempty"`
}

// DedupPoliciesResponse is what makes one issue of what several tools report.
type DedupPoliciesResponse struct {
	Items      []DedupPolicyItem `json:"items"`
	Configured bool              `json:"configured"`
	// SetAside is how many findings are duplicates now because a policy says so.
	SetAside int `json:"set_aside"`
}

// handleListDedupPolicies handles GET /api/v1/dedup-policies.
func (a *API) handleListDedupPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	res := DedupPoliciesResponse{Items: []DedupPolicyItem{}}
	st, ok := a.store.(dedupReader)
	if !ok {
		writeJSON(w, http.StatusOK, res)
		return
	}
	res.Configured = true
	raw, err := st.ListPoliciesByKind(r.Context(), tenantID, crosstool.Kind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list dedup policies")
		return
	}
	_, decides, perr := workflow.CrossToolPolicy(r.Context(), st, tenantID)
	if perr != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not resolve active dedup policy")
		return
	}
	for _, p := range raw {
		it := DedupPolicyItem{Origin: p.Origin, Namespace: p.Namespace, Name: p.Name, Ref: automation.Ref(p.Origin, p.Namespace, p.Name), Error: p.Error}
		it.Decides = it.Ref == decides
		if sp, err := crosstool.Parse(p.Spec); err == nil {
			it.Spec = sp.CrossTool
		} else {
			var loose crosstool.Spec
			_ = json.Unmarshal(p.Spec, &loose)
			it.Spec = loose.CrossTool
			if it.Error == "" {
				it.Error = err.Error() // accepted by another version
			}
		}
		res.Items = append(res.Items, it)
	}
	if res.SetAside, err = st.CountSetAside(r.Context(), tenantID); err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not count what the dedup policies set aside")
		return
	}
	writeJSON(w, http.StatusOK, res)
}
