package query

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// reportIngestReader reads the ReportIngest resources of a tenant and what the server did with them (D177, D249).
type reportIngestReader interface {
	PolicyObjectReader
	ListReportIngestStates(ctx context.Context, tenantID uuid.UUID) ([]domain.ReportIngestProgress, error)
}

// ReportIngestItem is a ReportIngest resource: the report it names in the raw bucket, and the run it became.
type ReportIngestItem struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace,omitempty"`
	Application string `json:"application,omitempty"`
	Parser      string `json:"parser,omitempty"`
	ObjectKey   string `json:"object_key,omitempty"`
	// State is started (it has a run), waiting (nothing yet, tried again), refused (nothing until the spec changes),
	// or pending (the server has not looked at this spec yet).
	State string `json:"state"`
	// Reason and Message say why there is no run.
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	// RunID and RunStatus are the run; the status is absent once retention has removed the run.
	RunID     *uuid.UUID             `json:"run_id,omitempty"`
	RunStatus domain.IngestRunStatus `json:"run_status,omitempty"`
	UpdatedAt time.Time              `json:"updated_at"`
}

// handleListReportIngests handles GET /api/v1/report-ingests: the reports the tenant asked for from object storage. A
// report that was not there yet, or that was refused, showed only in the status of the Kubernetes resource (D249).
func (a *API) handleListReportIngests(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	out := []ReportIngestItem{}
	st, ok := a.store.(reportIngestReader)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
		return
	}
	objs, err := st.ListPoliciesByKind(r.Context(), tenantID, domain.ReportIngestKind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the reports asked for from storage")
		return
	}
	states, err := st.ListReportIngestStates(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read what became of the reports")
		return
	}
	byName := make(map[[2]string]domain.ReportIngestProgress, len(states))
	for _, s := range states {
		byName[[2]string{s.Namespace, s.Name}] = s
	}
	for _, o := range objs {
		if o.Origin == "tenant" {
			out = append(out, reportIngestItem(o, byName[[2]string{o.Namespace, o.Name}]))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func reportIngestItem(o domain.StoredPolicyObject, st domain.ReportIngestProgress) ReportIngestItem {
	it := ReportIngestItem{Name: o.Name, Namespace: o.Namespace, State: "pending", UpdatedAt: o.UpdatedAt}
	sp, err := domain.ParseReportIngestSpec(o.Spec)
	if err == nil {
		it.Application, it.Parser, it.ObjectKey = sp.ApplicationSlug, sp.Parser, sp.ObjectKey
	}
	if o.Error != "" || !o.InForce || err != nil {
		it.State, it.Reason, it.Message = "refused", "InvalidSpec", o.Error
		if it.Message == "" && err != nil {
			it.Message = err.Error()
		}
		if rest, found := strings.CutPrefix(o.Error, domain.ReportIngestObjectOutsideTenant+": "); found {
			it.Reason, it.Message = domain.ReportIngestObjectOutsideTenant, rest
		}
		return it
	}
	// A state of an earlier spec says nothing of this one.
	if st.UploadKey != domain.ReportIngestUploadKey(o.Namespace, o.Name, sp) {
		return it
	}
	it.UpdatedAt = st.UpdatedAt
	switch {
	case st.IngestRunID != nil:
		it.State, it.RunID, it.RunStatus = "started", st.IngestRunID, st.RunStatus
	case domain.ReportIngestRefusedForGood(st.Reason):
		it.State, it.Reason, it.Message = "refused", st.Reason, st.Message
	default:
		it.State, it.Reason, it.Message = "waiting", st.Reason, st.Message
	}
	return it
}
