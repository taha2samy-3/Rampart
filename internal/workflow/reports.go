package workflow

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/report"
	"rampart/internal/risk"
	"rampart/internal/schedule"
	"rampart/internal/store"
	"rampart/internal/version"
)

// ReportStore has what a report says, and keeps the reports (PostgreSQL).
type ReportStore interface {
	GetTenant(ctx context.Context, tenantID uuid.UUID) (*domain.Tenant, error)
	ApplicationSummaries(ctx context.Context, tenantID uuid.UUID) ([]domain.AppSummary, error)
	ListConnectors(ctx context.Context, tenantID uuid.UUID, types ...domain.ConnectorType) ([]domain.Connector, error)
	CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
	ReportFacts(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, from, now time.Time) (*domain.ReportFacts, error)
	StartReportSchedule(ctx context.Context, tenantID uuid.UUID, source, schedule string, now time.Time) error
	SaveReport(ctx context.Context, tenantID uuid.UUID, r *domain.Report, pdf []byte) (bool, error)
	GetRiskPolicySpec(ctx context.Context, tenantID uuid.UUID) ([]byte, bool, error)
}

// ReportScorer explains the scores in a report: the policies in force, and what each finding got its points for (scoring.Scorer).
type ReportScorer interface {
	RiskPolicy(ctx context.Context, tenantID uuid.UUID) *risk.Policy
	Policy(ctx context.Context, tenantID uuid.UUID) domain.SLAPolicy
	Breakdowns(ctx context.Context, tenantID uuid.UUID, fs []*domain.Finding) (map[uuid.UUID]risk.ScoreBreakdown, error)
}

// ReportSender sends a report with the connectors that are named.
type ReportSender interface {
	RouteReport(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, reportID uuid.UUID, names []string) []error
}

// ReportFrameworks says where applications stand against the frameworks (query.API).
type ReportFrameworks interface {
	ReportFrameworks(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, now time.Time) (map[uuid.UUID]*domain.ReportCompliance, error)
}

// ReportRequest is what one report is about.
type ReportRequest struct {
	ID     uuid.UUID // its reference is made from it
	Title  string
	Names  []string    // of applications; none is all of them
	AppIDs []uuid.UUID // optional exact application IDs (preferred over Names when supplied)
	Days   int
	Link   string // the address of the web app
}

// AmbiguousApplicationError says an application selector matched more than one application.
type AmbiguousApplicationError struct {
	Selector string
	Count    int
}

func (e *AmbiguousApplicationError) Error() string {
	return fmt.Sprintf("application selector %q is ambiguous (%d matching applications)", e.Selector, e.Count)
}

// MakeReport makes the report of a tenant about the days before now. Without a scorer it is written with the built-in policies, and the
// points of the findings are left out. Without fw it says nothing about compliance.
func MakeReport(ctx context.Context, st ReportStore, sc ReportScorer, fw ReportFrameworks, tenantID uuid.UUID, q ReportRequest, now time.Time) ([]byte, error) {
	names := q.Names
	t, err := st.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the tenant: %w", err)
	}
	if t == nil {
		return nil, store.ErrNotFound
	}
	var ids []uuid.UUID
	if len(q.AppIDs) > 0 {
		ids = append(ids, q.AppIDs...)
		if len(names) == 0 {
			apps, err := st.ApplicationSummaries(ctx, tenantID)
			if err != nil {
				return nil, fmt.Errorf("reading the applications: %w", err)
			}
			byID := make(map[uuid.UUID]string, len(apps))
			for _, a := range apps {
				byID[a.ID] = a.Name
			}
			for _, id := range ids {
				if n := byID[id]; n != "" {
					names = append(names, n)
				}
			}
		}
	} else if len(names) > 0 {
		apps, err := st.ApplicationSummaries(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("reading the applications: %w", err)
		}
		var missing []string
		for _, n := range names {
			var slugMatches, nameMatches []uuid.UUID
			for _, a := range apps {
				if a.Slug == n {
					slugMatches = append(slugMatches, a.ID)
				} else if a.Name == n {
					nameMatches = append(nameMatches, a.ID)
				}
			}
			matches := append(slugMatches, nameMatches...)
			switch len(matches) {
			case 0:
				missing = append(missing, n)
			case 1:
				ids = append(ids, matches[0])
			default:
				return nil, &AmbiguousApplicationError{Selector: n, Count: len(matches)}
			}
		}
		// A report that leaves one out without a word would be read as if all were well with it.
		if len(missing) > 0 {
			return nil, &MissingApplicationsError{missing}
		}
	}
	d := &report.Data{Title: q.Title, Tenant: t.DisplayName, Applications: names, From: now.AddDate(0, 0, -q.Days), To: now, Link: strings.TrimRight(q.Link, "/"),
		Reference: domain.ReportReference(q.ID, now), Version: version.Version, Risk: risk.Builtin().Describe(), SLAPolicy: domain.DefaultSLAPolicy()}
	if d.Tenant == "" {
		d.Tenant = t.Slug
	}
	facts, err := st.ReportFacts(ctx, tenantID, ids, d.From, now)
	if err != nil {
		return nil, fmt.Errorf("reading the numbers: %w", err)
	}
	d.ReportFacts = *facts
	if err := frameworks(ctx, fw, tenantID, d, now); err != nil {
		return nil, fmt.Errorf("reading the frameworks: %w", err)
	}
	if sc != nil {
		d.Risk, d.SLAPolicy = sc.RiskPolicy(ctx, tenantID).Describe(), sc.Policy(ctx, tenantID)
		if _, d.Customised, err = st.GetRiskPolicySpec(ctx, tenantID); err != nil {
			return nil, fmt.Errorf("reading the risk policy: %w", err)
		}
		if err := explain(ctx, sc, tenantID, d); err != nil {
			return nil, fmt.Errorf("explaining the scores: %w", err)
		}
	}
	return report.Render(d)
}

// frameworks adds where each application that the report describes stands against the frameworks.
func frameworks(ctx context.Context, fw ReportFrameworks, tenantID uuid.UUID, d *report.Data, now time.Time) error {
	apps := d.ReportFacts.Applications
	var ids []uuid.UUID
	for _, a := range apps {
		if a.Listed {
			ids = append(ids, a.ID)
		}
	}
	if fw == nil || len(ids) == 0 {
		return nil
	}
	got, err := fw.ReportFrameworks(ctx, tenantID, ids, now)
	if err != nil {
		return err
	}
	for i := range apps {
		apps[i].Compliance = got[apps[i].ID]
	}
	return nil
}

// explain gives every finding of a report the parts of its score. A score that the parts do not add up to was worked out before something
// became known; it is worked out again soon, and until then the report shows no sum rather than a wrong one.
func explain(ctx context.Context, sc ReportScorer, tenantID uuid.UUID, d *report.Data) error {
	lists := [][]domain.ReportFinding{d.Exploited, d.Overdue, d.Top}
	for _, a := range d.ReportFacts.Applications {
		lists = append(lists, a.Findings)
	}
	var fs []*domain.Finding
	for _, l := range lists {
		for _, f := range l {
			if f.Stored != nil {
				fs = append(fs, f.Stored)
			}
		}
	}
	if len(fs) == 0 {
		return nil
	}
	parts, err := sc.Breakdowns(ctx, tenantID, fs)
	if err != nil {
		return err
	}
	for _, l := range lists {
		for i := range l {
			if b, ok := parts[l[i].ID]; ok && b.TotalScore == l[i].Score {
				l[i].Points = report.Points(b)
			}
		}
	}
	return nil
}

// MissingApplicationsError says which applications of a report are not there.
type MissingApplicationsError struct{ Names []string }

func (e *MissingApplicationsError) Error() string {
	return "there is no application " + strings.Join(e.Names, ", ")
}

// Reports makes the scheduled reports when they are due.
type Reports struct {
	st     ReportStore
	sender ReportSender
	scorer ReportScorer
	fw     ReportFrameworks
	link   string
	log    *slog.Logger
}

// NewReports makes one. sender may be nil: the reports are made and kept, and nobody is sent them. scorer and fw may be nil, see MakeReport.
func NewReports(st ReportStore, sender ReportSender, scorer ReportScorer, fw ReportFrameworks, link string, log *slog.Logger) *Reports {
	return &Reports{st: st, sender: sender, scorer: scorer, fw: fw, link: link, log: log}
}

// Run makes the report of one schedule if it is due, and says whether it did. What can be put right by a person (an application that is not
// there, a connector that is not) is written on the report, which is kept; what may pass is returned, and tried again in the next round.
func (rs *Reports) Run(ctx context.Context, s store.ScheduledReport, now time.Time) (bool, error) {
	sp, err := report.Parse(s.Spec)
	if err != nil {
		return false, fmt.Errorf("the spec in force cannot be read: %w", err)
	}
	if s.Since.IsZero() || sp.Suspend { // while it is suspended nothing adds up that would be sent when it is taken up again
		return false, rs.st.StartReportSchedule(ctx, s.TenantID, s.Source, sp.Schedule, now)
	}
	due, ok := sp.Due(s.Since, now)
	if !ok {
		return false, nil
	}
	title := sp.Title
	if title == "" {
		title = "Security report"
	}
	r := &domain.Report{ID: domain.NewID(), Source: s.Source, Title: title, DueAt: due, From: now.AddDate(0, 0, -sp.Days), To: now,
		Applications: sp.Applications, Connectors: sp.Connectors, CreatedAt: now}
	pdf, err := MakeReport(ctx, rs.st, rs.scorer, rs.fw, s.TenantID, ReportRequest{ID: r.ID, Title: sp.Title, Names: sp.Applications, Days: sp.Days, Link: rs.link}, now)
	if missing, ok := err.(*MissingApplicationsError); ok {
		r.Error = missing.Error()
	} else if ambig, ok := err.(*AmbiguousApplicationError); ok {
		r.Error = ambig.Error()
	} else if err != nil {
		return false, err
	}
	conns, err := rs.st.ListConnectors(ctx, s.TenantID)
	if err != nil {
		return false, fmt.Errorf("reading the connectors: %w", err)
	}
	var send, wrong []string
	for _, n := range sp.Connectors {
		if i := slices.IndexFunc(conns, func(c domain.Connector) bool { return c.Name == n }); i >= 0 && conns[i].IsNotifier() {
			send = append(send, n)
		} else {
			wrong = append(wrong, n)
		}
	}
	if len(wrong) > 0 && r.Error == "" {
		r.Error = "no connector that sends messages is named " + strings.Join(wrong, ", ")
	}
	n := &domain.Notification{Kind: domain.NotifyReport, CreatedAt: now, Link: "/reports",
		Title: title + ", " + now.UTC().Format("2 January 2006"),
		Body:  fmt.Sprintf("The report about the last %d days is ready.", sp.Days)}
	if pdf == nil {
		n.Title, n.Body = "A report could not be made: "+title, r.Error+"."
	} else if r.Error != "" {
		n.Body += " Not everybody got it: " + r.Error + "."
	}
	var saved bool
	notifSaved := false
	if atomicSaver, ok := rs.st.(interface {
		SaveReportWithNotification(ctx context.Context, tenantID uuid.UUID, r *domain.Report, pdf []byte, n *domain.Notification, destinations []string) (bool, error)
	}); ok {
		saved, err = atomicSaver.SaveReportWithNotification(ctx, s.TenantID, r, pdf, n, send)
		if err != nil || !saved {
			return false, err
		}
		notifSaved = true
	} else {
		saved, err = rs.st.SaveReport(ctx, s.TenantID, r, pdf)
		if err != nil || !saved {
			return false, err
		}
	}
	var postErrs []error
	if !notifSaved {
		if err := rs.st.CreateNotification(ctx, s.TenantID, n); err != nil {
			rs.log.Warn("reports: telling people failed", "tenant", s.TenantID, "report", s.Source, "error", err)
			postErrs = append(postErrs, fmt.Errorf("creating report notification: %w", err))
		}
	}
	if pdf != nil && rs.sender != nil && len(send) > 0 {
		for _, err := range rs.sender.RouteReport(ctx, s.TenantID, n, r.ID, send) {
			if err != nil {
				rs.log.Warn("reports: sending failed", "tenant", s.TenantID, "report", s.Source, "error", err)
				postErrs = append(postErrs, err)
			}
		}
	}
	return true, errors.Join(postErrs...)
}

// RunReports makes the scheduled reports of every tenant when they are due. One replica works at a time.
func RunReports(ctx context.Context, rs *Reports, sys store.Store, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	lister, ok := sys.(interface {
		ScheduledReports(ctx context.Context) ([]store.ScheduledReport, error)
	})
	if !ok {
		return
	}
	task := schedule.Task{ID: schedule.Reports, Lock: 0x52414d50_5245504f, Every: interval, Pool: pool, Log: log} // "RAMPREPO"
	task.Loop(ctx, func(ctx context.Context) {
		all, err := lister.ScheduledReports(ctx)
		if err != nil {
			log.Warn("reports: listing the schedules failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		for _, s := range all {
			made, err := rs.Run(ctx, s, time.Now().UTC())
			switch {
			case err != nil && made:
				log.Warn("scheduled report was saved, but notification or delivery failed; schedule already advanced", "tenant", s.TenantID, "report", s.Source, "error", err)
				schedule.FailFor(ctx, s.TenantID, err)
			case err != nil:
				log.Warn("a scheduled report was not made; the next round tries again", "tenant", s.TenantID, "report", s.Source, "error", err)
				schedule.FailFor(ctx, s.TenantID, err)
			case made:
				log.Info("scheduled report made", "tenant", s.TenantID, "report", s.Source)
			}
		}
	})
}
