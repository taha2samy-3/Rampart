package query

import (
	"net/http"

	"rampart/internal/domain"
)

// RetentionConfig is what the configuration says of retention: whether the sweep deletes at all, and the periods where no
// resource says otherwise.
type RetentionConfig struct {
	Enabled bool
	Policy  domain.RetentionPolicy
}

// SetRetention tells the API the retention it shows at GET /api/v1/retention.
func (a *API) SetRetention(c RetentionConfig) { a.retention = c }

// RetentionPeriod is how long one kind of data is kept.
type RetentionPeriod struct {
	// Name is the field of a RetentionPolicy: rawReportsDays, sboms.keepPerTrack.
	Name string `json:"name"`
	// Value is in days, and a number of SBOMs for sboms.keepPerTrack. 0 keeps for ever, or any number.
	Value int `json:"value"`
	// SetBy is configuration, cluster (a ClusterRetentionPolicy) or tenant (a RetentionPolicy).
	SetBy string `json:"set_by"`
}

// RetentionProblem is a policy whose newest version is refused; the last good one, if there was one, stays in force.
type RetentionProblem struct {
	Resource string `json:"resource"`
	Error    string `json:"error"`
}

// TenantRetention is the answer of GET /api/v1/retention.
type TenantRetention struct {
	// Enabled is false when the platform deletes nothing, whatever the periods say.
	Enabled bool `json:"enabled"`
	// Stopped says why nothing is deleted although retention is on: a policy that cannot be read. Empty otherwise.
	Stopped string            `json:"stopped,omitempty"`
	Periods []RetentionPeriod `json:"periods"`
	// Resources are the policies in force: "cluster/<name>" and "<namespace>/<name>".
	Resources []string           `json:"resources"`
	Problems  []RetentionProblem `json:"problems"`
}

// handleGetRetention handles GET /api/v1/retention: how long the data of the tenant is kept, and whose word it is (D244).
func (a *API) handleGetRetention(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	var stored []domain.StoredPolicyObject
	if st, ok := a.store.(PolicyObjectReader); ok {
		var err error
		if stored, err = st.ListPoliciesByKind(r.Context(), tenantID, domain.RetentionPolicyKind); err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Could not read the retention policies")
			return
		}
	}
	out := TenantRetention{Enabled: a.retention.Enabled, Periods: []RetentionPeriod{}, Resources: []string{}, Problems: []RetentionProblem{}}
	for _, p := range stored {
		if p.Error != "" {
			out.Problems = append(out.Problems, RetentionProblem{Resource: p.Ref(), Error: p.Error})
		}
	}
	got, err := domain.ResolveRetention(a.retention.Policy, stored)
	if err != nil {
		out.Stopped = err.Error()
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.Resources = append(out.Resources, got.Resources...)
	for _, f := range got.Policy.Periods() {
		out.Periods = append(out.Periods, RetentionPeriod{Name: f.Name, Value: f.Value, SetBy: got.SetBy(f.Name)})
	}
	writeJSON(w, http.StatusOK, out)
}
