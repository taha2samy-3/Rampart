package query

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/query/grammar"
	"rampart/internal/store"
)

// TopFinding is one of the worst findings of an application, as the application page lists it.
type TopFinding struct {
	ID              uuid.UUID  `json:"id"`
	Title           string     `json:"title"`
	Band            string     `json:"band"`
	RiskScore       int        `json:"risk_score"`
	State           string     `json:"state"`
	Due             *time.Time `json:"sla_due_date,omitempty"`
	VulnerabilityID *string    `json:"vulnerability_id,omitempty"`
	RuleID          string     `json:"rule_id,omitempty"`
}

// ApplicationPage is GET /api/v1/applications/{id}/summary (docs/11): the summary, the SLA standing, the MTTR, the
// coverage, and the worst findings.
type ApplicationPage struct {
	domain.AppDetail
	TopFindings  []TopFinding       `json:"top_findings"`
	ScanCoverage []CategoryCoverage `json:"scan_coverage"`
	// Context is what the score knows about the application, and who owns it (D136).
	Context ApplicationContext `json:"context"`
}

// ApplicationContext is what the score reads about an application.
type ApplicationContext struct {
	BusinessCriticality  string   `json:"business_criticality"`
	InternetFacing       bool     `json:"internet_facing"`
	DataClassification   []string `json:"data_classification"`
	CompensatingControls []string `json:"compensating_controls"`
	Lifecycle            string   `json:"lifecycle"`
	// What the application is and where it runs (D140). Type is "repo", "machine" or empty (repository-wide); Environment is empty when nobody said.
	Type        string `json:"type,omitempty"`
	Repository  string `json:"repository,omitempty"`
	Branch      string `json:"branch,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Environment string `json:"environment"`
	// ManagedBy is "crd" when an Application resource owns it (read only here), else "ui" or "none".
	ManagedBy string `json:"managed_by"`
	// Attributes holds arbitrary enterprise context attributes (D55) evaluated by custom risk policies.
	Attributes map[string]any `json:"attributes,omitempty"`
}

// aggregator returns the store's aggregates, or answers 501 when it has none (the in-memory store).
func (a *API) aggregator(w http.ResponseWriter) (store.Aggregator, bool) {
	ag, ok := a.store.(store.Aggregator)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Aggregates need PostgreSQL")
		return nil, false
	}
	return ag, true
}

func (a *API) handleListHierarchy(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	rollups, err := a.store.HierarchyRollups(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to list hierarchy rollups")
		return
	}
	if rollups == nil {
		rollups = []domain.HierarchyRollup{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rollups})
}

func (a *API) handleListApplications(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	ag, ok := a.aggregator(w)
	if !ok {
		return
	}
	apps, err := ag.ApplicationSummaries(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to list applications")
		return
	}
	if apps == nil {
		apps = []domain.AppSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": apps})
}

func (a *API) handleApplicationSummary(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	ag, ok := a.aggregator(w)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return
	}
	detail, err := ag.ApplicationDetail(r.Context(), tenantID, id)
	if err != nil {
		if err == store.ErrNotFound {
			problem(w, http.StatusNotFound, "not-found", "Application not found")
		} else {
			problem(w, http.StatusInternalServerError, "internal", "Failed to read the application")
		}
		return
	}
	page := ApplicationPage{AppDetail: *detail, TopFindings: []TopFinding{}, ScanCoverage: scanCoverage(*detail, a.familyCategories(r.Context(), tenantID, detail.FamilyCategories))}
	if app, err := a.store.GetApplication(r.Context(), tenantID, id); err == nil && app != nil {
		page.Tags = app.Tags
		page.Context = ApplicationContext{
			BusinessCriticality: app.BusinessCriticality, InternetFacing: app.InternetFacing, Lifecycle: app.Lifecycle, ManagedBy: app.ManagedBy,
			DataClassification: nonNilStrings(app.DataClassification), CompensatingControls: nonNilStrings(app.CompensatingControls),
			Type: app.Type, Repository: app.Repository, Branch: app.Branch, Hostname: app.Hostname, Environment: app.Environment,
			Attributes: app.Attributes,
		}
	}
	if fq, ok := a.store.(FindingQuerier); ok {
		q, _ := grammar.Parse("app:" + id.String() + " state:open,under_investigation,affected")
		if top, err := fq.QueryFindings(r.Context(), tenantID, &q, "-score", 5, nil); err == nil {
			for _, f := range top {
				page.TopFindings = append(page.TopFindings, TopFinding{
					ID:              f.ID,
					Title:           f.Title,
					Band:            string(f.RiskBand),
					RiskScore:       f.RiskScore,
					State:           string(f.State),
					Due:             f.SLADue,
					VulnerabilityID: f.VulnerabilityID,
					RuleID:          f.RuleID,
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, page)
}

type historian interface {
	ApplicationHistory(ctx context.Context, tenantID, appID uuid.UUID, days int) (*domain.RiskHistory, error)
	TenantCharts(ctx context.Context, tenantID uuid.UUID, days int) (*domain.TenantCharts, error)
}

func (a *API) historian(w http.ResponseWriter) (historian, bool) {
	h, ok := a.store.(historian)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Aggregates need PostgreSQL")
	}
	return h, ok
}

// chartDays is the period the charts look back; what is not between 7 and 180 is 90.
func chartDays(r *http.Request) int {
	if v, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && v >= 7 && v <= 180 {
		return v
	}
	return 90
}

// handleApplicationTrend is GET /api/v1/applications/{id}/trend?days=90: the application's open findings per day
// and per band, their ages and their deadlines, for the charts of the application page.
func (a *API) handleApplicationTrend(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	hs, ok := a.historian(w)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return
	}
	if app, err := a.store.GetApplication(r.Context(), tenantID, id); err != nil || app == nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return
	}
	h, err := hs.ApplicationHistory(r.Context(), tenantID, id, chartDays(r))
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to compute the trend")
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// handleTenantCharts is GET /api/v1/dashboards/charts?days=90: the same for the whole tenant, with the time to fix and
// the applications and teams that have late findings (D247).
func (a *API) handleTenantCharts(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	hs, ok := a.historian(w)
	if !ok {
		return
	}
	c, err := hs.TenantCharts(r.Context(), tenantID, chartDays(r))
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to compute the charts")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) handleOverview(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	ag, ok := a.aggregator(w)
	if !ok {
		return
	}
	hours := 24
	if v, err := strconv.Atoi(r.URL.Query().Get("sinceHours")); err == nil && v >= 1 && v <= 168 {
		hours = v
	}
	o, err := ag.Overview(r.Context(), tenantID, time.Now().UTC().Add(-time.Duration(hours)*time.Hour))
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to compute the overview")
		return
	}
	writeJSON(w, http.StatusOK, o)
}

// handleTrend is GET /api/v1/metrics/trend?metric=open|new|closed&days=30 (docs/11), one point per day.
func (a *API) handleTrend(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	ag, ok := a.aggregator(w)
	if !ok {
		return
	}
	metric := r.URL.Query().Get("metric")
	if metric == "" {
		metric = "open"
	}
	if metric != "open" && metric != "new" && metric != "closed" {
		problem(w, http.StatusBadRequest, "validation", "metric must be open, new or closed")
		return
	}
	days := 30
	if v, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && v >= 1 && v <= 180 {
		days = v
	}
	pts, err := ag.Trend(r.Context(), tenantID, days)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to compute the trend")
		return
	}
	type point struct {
		Day   string `json:"day"`
		Value int    `json:"value"`
	}
	out := make([]point, 0, len(pts))
	for _, p := range pts {
		v := p.Open
		switch metric {
		case "new":
			v = p.New
		case "closed":
			v = p.Closed
		}
		out = append(out, point{Day: p.Day.UTC().Format("2006-01-02"), Value: v})
	}
	writeJSON(w, http.StatusOK, map[string]any{"metric": metric, "points": out})
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
