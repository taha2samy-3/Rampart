package workflow

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/report"
	"rampart/internal/schedule"
	"rampart/internal/store"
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
}

// ReportSender sends a report with the connectors that are named.
type ReportSender interface {
	RouteReport(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, reportID uuid.UUID, names []string) []error
}

// MakeReport makes the report of a tenant about the days before now. names are applications; none is all of them.
func MakeReport(ctx context.Context, st ReportStore, tenantID uuid.UUID, title string, names []string, days int, link string, now time.Time) ([]byte, error) {
	t, err := st.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the tenant: %w", err)
	}
	if t == nil {
		return nil, store.ErrNotFound
	}
	var ids []uuid.UUID
	if len(names) > 0 {
		apps, err := st.ApplicationSummaries(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("reading the applications: %w", err)
		}
		var missing []string
		for _, n := range names {
			i := slices.IndexFunc(apps, func(a domain.AppSummary) bool { return a.Name == n || a.Slug == n })
			if i < 0 {
				missing = append(missing, n)
				continue
			}
			ids = append(ids, apps[i].ID)
		}
		// A report that leaves one out without a word would be read as if all were well with it.
		if len(missing) > 0 {
			return nil, &MissingApplicationsError{missing}
		}
	}
	d := &report.Data{Title: title, Tenant: t.DisplayName, Applications: names, From: now.AddDate(0, 0, -days), To: now, Link: strings.TrimRight(link, "/")}
	if d.Tenant == "" {
		d.Tenant = t.Slug
	}
	facts, err := st.ReportFacts(ctx, tenantID, ids, d.From, now)
	if err != nil {
		return nil, fmt.Errorf("reading the numbers: %w", err)
	}
	d.ReportFacts = *facts
	return report.Render(d)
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
	link   string
	log    *slog.Logger
}

// NewReports makes one. sender may be nil: the reports are made and kept, and nobody is sent them.
func NewReports(st ReportStore, sender ReportSender, link string, log *slog.Logger) *Reports {
	return &Reports{st: st, sender: sender, link: link, log: log}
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
	pdf, err := MakeReport(ctx, rs.st, s.TenantID, sp.Title, sp.Applications, sp.Days, rs.link, now)
	if missing, ok := err.(*MissingApplicationsError); ok {
		r.Error = missing.Error()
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
	saved, err := rs.st.SaveReport(ctx, s.TenantID, r, pdf)
	if err != nil || !saved {
		return false, err
	}
	n := &domain.Notification{Kind: domain.NotifyReport, CreatedAt: now, Link: "/reports",
		Title: title + ", " + now.UTC().Format("2 January 2006"),
		Body:  fmt.Sprintf("The report about the last %d days is ready.", sp.Days)}
	if pdf == nil {
		n.Title, n.Body = "A report could not be made: "+title, r.Error+"."
	} else if r.Error != "" {
		n.Body += " Not everybody got it: " + r.Error + "."
	}
	if err := rs.st.CreateNotification(ctx, s.TenantID, n); err != nil {
		rs.log.Warn("reports: telling people failed", "tenant", s.TenantID, "report", s.Source, "error", err)
	}
	if pdf != nil && rs.sender != nil && len(send) > 0 {
		for _, err := range rs.sender.RouteReport(ctx, s.TenantID, n, r.ID, send) {
			rs.log.Warn("reports: sending failed", "tenant", s.TenantID, "report", s.Source, "error", err)
		}
	}
	return true, nil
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
			if made, err := rs.Run(ctx, s, time.Now().UTC()); err != nil {
				log.Warn("a scheduled report was not made; the next round tries again", "tenant", s.TenantID, "report", s.Source, "error", err)
				schedule.FailFor(ctx, s.TenantID, err)
			} else if made {
				log.Info("scheduled report made", "tenant", s.TenantID, "report", s.Source)
			}
		}
	})
}
