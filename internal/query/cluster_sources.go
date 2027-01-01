package query

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"rampart/internal/collector"
	"rampart/internal/domain"
)

// clusterSourceReader reads what the collector does (D236).
type clusterSourceReader interface {
	PolicyObjectReader
	ListClusterScanSourceStatus(ctx context.Context) ([]domain.ClusterScanSourceStatus, error)
	ClusterReportCounts(ctx context.Context, tenantID uuid.UUID) ([]domain.ClusterReportCount, error)
}

// ClusterSourceItem is a ClusterScanSource as one tenant sees it: how reading goes, and what it gave this tenant.
type ClusterSourceItem struct {
	Name     string `json:"name"`
	Cluster  string `json:"cluster"`
	Interval string `json:"interval"`
	// Reason is why nothing is read: Pending, Suspended, Forbidden, AnotherCluster, ReadFailed, StoreError or Invalid. Empty: it is read.
	Reason    string                  `json:"reason,omitempty"`
	CheckedAt *time.Time              `json:"checked_at,omitempty"`
	Resources []ClusterSourceResource `json:"resources"`
	// RunningImages is true when the source reads the pods too, and RunningReason why it cannot (D238).
	RunningImages bool   `json:"running_images,omitempty"`
	RunningReason string `json:"running_reason,omitempty"`
}

// ClusterSourceResource is one kind of report.
type ClusterSourceResource struct {
	Resource string `json:"resource"`
	Parser   string `json:"parser"`
	// Reason is why this one is not read, such as NotInCluster. The operator writes the details in the status of the resource.
	Reason string `json:"reason,omitempty"`
	// Workloads and Reports are the tenant's own.
	Workloads int `json:"workloads"`
	Reports   int `json:"reports"`
	// ReadAt is when one of them last changed.
	ReadAt *time.Time `json:"read_at,omitempty"`
}

// handleListClusterSources handles GET /api/v1/cluster-sources: the reports that are read in the cluster, and the tenant's share of them.
// The numbers of the whole cluster, and messages that may name what another tenant runs, are in the status of the resource only.
func (a *API) handleListClusterSources(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	out := []ClusterSourceItem{}
	st, ok := a.store.(clusterSourceReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": false})
		return
	}
	raw, err := st.ListPoliciesByKind(r.Context(), tenantID, domain.ClusterScanSourceKind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the sources of cluster reports")
		return
	}
	statuses, err := st.ListClusterScanSourceStatus(r.Context())
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read how the reading of the cluster goes")
		return
	}
	counts, err := st.ClusterReportCounts(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not count what was read in the cluster")
		return
	}
	for _, p := range raw {
		out = append(out, clusterSourceItem(p, statuses, counts))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "configured": true})
}

func clusterSourceItem(p domain.StoredPolicyObject, statuses []domain.ClusterScanSourceStatus, counts []domain.ClusterReportCount) ClusterSourceItem {
	it := ClusterSourceItem{Name: p.Name, Resources: []ClusterSourceResource{}}
	sp, err := domain.ParseClusterScanSourceSpec(p.Spec)
	if err != nil || !p.InForce {
		it.Reason = "Invalid"
		return it
	}
	it.Cluster, it.Interval, it.Reason = sp.Cluster, sp.Every().String(), "Pending"
	it.RunningImages = sp.RunningImages
	reasons := map[string]string{}
	for _, st := range statuses {
		if st.Name == p.Name && st.SpecHash == collector.SpecHash(sp) {
			it.Reason, it.CheckedAt = st.Reason, &st.CheckedAt
			if st.Running != nil {
				it.RunningReason = st.Running.Reason
			}
			for _, r := range st.Resources {
				reasons[r.Resource] = r.Reason
			}
		}
	}
	for _, g := range sp.Reports {
		for _, name := range g.Resources {
			r := ClusterSourceResource{Resource: name + "." + g.Group, Parser: g.Parser}
			r.Reason = reasons[r.Resource]
			for _, c := range counts {
				if c.Source == p.Name && c.Resource == r.Resource && c.Cluster == sp.Cluster {
					r.Workloads, r.Reports, r.ReadAt = c.Workloads, c.Reports, &c.ReadAt
				}
			}
			it.Resources = append(it.Resources, r)
		}
	}
	return it
}
