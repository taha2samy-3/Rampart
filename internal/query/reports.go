package query

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/report"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// reportStore is what the reports need (PostgreSQL).
type reportStore interface {
	workflow.ReportStore
	PolicyObjectReader
	ListReports(ctx context.Context, tenantID uuid.UUID) ([]domain.Report, error)
	ReportFile(ctx context.Context, tenantID, id uuid.UUID) (*domain.Report, []byte, error)
}

// ReportSchedule is a ScheduledReport of the tenant (D241).
type ReportSchedule struct {
	Namespace    string   `json:"namespace"`
	Name         string   `json:"name"`
	Title        string   `json:"title,omitempty"`
	Schedule     string   `json:"schedule"`
	Days         int      `json:"days"`
	Applications []string `json:"applications,omitempty"`
	Connectors   []string `json:"connectors"`
	Suspended    bool     `json:"suspended,omitempty"`
	// Next is when it comes next; absent when it is suspended.
	Next  *time.Time `json:"next,omitempty"`
	Error string     `json:"error,omitempty"`
}

// ReportsResponse is what is made on a schedule, and the reports that are kept, the newest first.
type ReportsResponse struct {
	Schedules []ReportSchedule `json:"schedules"`
	Items     []domain.Report  `json:"items"`
}

func (a *API) reports(w http.ResponseWriter, r *http.Request) (reportStore, uuid.UUID, bool) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return nil, tenantID, false
	}
	st, ok := a.store.(reportStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Reports need PostgreSQL")
	}
	return st, tenantID, ok
}

// handleListReports handles GET /api/v1/reports.
func (a *API) handleListReports(w http.ResponseWriter, r *http.Request) {
	st, tenantID, ok := a.reports(w, r)
	if !ok {
		return
	}
	res := ReportsResponse{Schedules: []ReportSchedule{}, Items: []domain.Report{}}
	raw, err := st.ListPoliciesByKind(r.Context(), tenantID, report.Kind)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the scheduled reports")
		return
	}
	now := time.Now().UTC()
	for _, p := range raw {
		it := ReportSchedule{Namespace: p.Namespace, Name: p.Name, Connectors: []string{}, Error: p.Error}
		if sp, err := report.Parse(p.Spec); err == nil {
			it.Title, it.Schedule, it.Days, it.Applications, it.Connectors, it.Suspended = sp.Title, sp.Schedule, sp.Days, sp.Applications, sp.Connectors, sp.Suspend
			if next := sp.Next(now); !next.IsZero() && p.InForce {
				it.Next = &next
			}
		} else if it.Error == "" {
			it.Error = err.Error()
		}
		res.Schedules = append(res.Schedules, it)
	}
	items, err := st.ListReports(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the reports")
		return
	}
	res.Items = append(res.Items, items...)
	writeJSON(w, http.StatusOK, res)
}

// handleReportFile handles GET /api/v1/reports/{id}/pdf: a report that was made on its schedule, as it was sent.
func (a *API) handleReportFile(w http.ResponseWriter, r *http.Request) {
	st, tenantID, ok := a.reports(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Report not found")
		return
	}
	rep, pdf, err := st.ReportFile(r.Context(), tenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		problem(w, http.StatusNotFound, "not-found", "Report not found")
		return
	}
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read the report")
		return
	}
	writePDF(w, rep.To, pdf)
}

// handleMakeReport handles GET /api/v1/reports/pdf?days=30&application=<id>: a report about now. It is not kept.
func (a *API) handleMakeReport(w http.ResponseWriter, r *http.Request) {
	st, tenantID, ok := a.reports(w, r)
	if !ok {
		return
	}
	days := report.DefaultDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < report.MinDays || n > report.MaxDays {
			problem(w, http.StatusBadRequest, "validation", fmt.Sprintf("days must be %d to %d", report.MinDays, report.MaxDays))
			return
		}
		days = n
	}
	var appIDs []uuid.UUID
	var names []string
	if v := r.URL.Query().Get("application"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			notFound(w, err, "Application not found")
			return
		}
		app, err := a.store.GetApplication(r.Context(), tenantID, id)
		if err != nil || app == nil {
			notFound(w, err, "Application not found")
			return
		}
		appIDs = []uuid.UUID{app.ID}
		names = []string{app.Name}
	}
	now := time.Now().UTC()
	var sc workflow.ReportScorer
	if a.scorer != nil { // a nil *Scorer in the interface would not be nil
		sc = a.scorer
	}
	pdf, err := workflow.MakeReport(r.Context(), st, sc, a, tenantID, workflow.ReportRequest{ID: domain.NewID(), AppIDs: appIDs, Names: names, Days: days, Link: a.publicURL}, now)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not make the report")
		return
	}
	writePDF(w, now, pdf)
}

func writePDF(w http.ResponseWriter, day time.Time, pdf []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Disposition", `attachment; filename="security-report-`+day.UTC().Format(time.DateOnly)+`.pdf"`)
	h.Set("Content-Length", strconv.Itoa(len(pdf)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(pdf)
}

// SetPublicURL tells the API the address of the web app, for the links in a report.
func (a *API) SetPublicURL(u string) { a.publicURL = strings.TrimRight(u, "/") }
