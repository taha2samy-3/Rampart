package store

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
	"rampart/internal/report"
	"rampart/internal/risk"
)

const (
	// reportLines is how many findings a list of what comes first names.
	reportLines = 10
	// reportApps is how many applications a report describes, and reportFindings how many findings it lists of all of them together. Each
	// application has at least reportLines of them. More would be a book: what is left out is counted in the report, and is in Rampart.
	reportApps     = 100
	reportFindings = 1000
	// reportAcceptances is how many accepted risks it lists, those that end first.
	reportAcceptances = 100
	// reportGaps is how many assets that lack a test are named for an application.
	reportGaps = 20
	// keepReports is how many reports of one schedule are kept: two years of a monthly one.
	keepReports = 24
)

// ofApps limits a query to some applications: $2 is NULL for all of them.
const ofApps = ` AND ($2::uuid[] IS NULL OR f.application_id = ANY($2))`

// ReportFacts reads what a report says about a tenant since from: about some applications, or about all of them when apps is nil.
func (s *PostgresStore) ReportFacts(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, from, now time.Time) (*domain.ReportFacts, error) {
	r := &domain.ReportFacts{Open: emptyBands(), Changes: domain.Changes{Since: from}}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT
				count(*) FILTER (WHERE f.first_seen < $3 AND (f.resolved_at IS NULL OR f.resolved_at >= $3)),
				count(*) FILTER (WHERE f.first_seen >= $3),
				count(*) FILTER (WHERE f.resolution = 'fixed' AND f.resolved_at >= $3)
			FROM finding f WHERE f.tenant_id = $1`+ofApps, tenantID, apps, from).
			Scan(&r.OpenBefore, &r.Changes.New, &r.Changes.Fixed); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(DISTINCT e.finding_id) FROM finding_event e JOIN finding f ON f.tenant_id = e.tenant_id AND f.id = e.finding_id
			WHERE e.tenant_id = $1`+ofApps+` AND e.type = 'reactivated' AND e.at >= $3`, tenantID, apps, from).Scan(&r.Changes.Reopened); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT
				count(*) FILTER (WHERE f.resolution = 'fixed' AND f.resolved_at <= f.sla_due_date),
				count(*) FILTER (WHERE f.resolution = 'fixed' AND f.resolved_at > f.sla_due_date),
				count(*) FILTER (WHERE f.state IN `+activeStates+` AND f.sla_breached_at IS NOT NULL)
			FROM finding f WHERE f.tenant_id = $1`+ofApps+` AND f.sla_due_date IS NOT NULL
				AND (f.resolved_at >= $3::timestamptz - interval '90 days' OR (f.state IN `+activeStates+` AND f.sla_breached_at IS NOT NULL))`, tenantID, apps, now).
			Scan(&r.SLA.Within, &r.SLA.Late, &r.SLA.Breached); err != nil {
			return err
		}
		if total := r.SLA.Within + r.SLA.Late + r.SLA.Breached; total > 0 {
			a := float64(r.SLA.Within) / float64(total)
			r.SLA.Adherence = &a
		}
		days := max(1, int(math.Round(now.Sub(from).Hours()/24)))
		var err error
		if r.Trend, err = bandTrend(ctx, tx, tenantID, apps, days, now); err != nil {
			return err
		}
		if r.MTTR, err = meanTimeToFix(ctx, tx, tenantID, apps); err != nil {
			return err
		}
		if err := ages(ctx, tx, tenantID, apps, now, &r.Ages); err != nil {
			return err
		}

		const active = `f.state IN ` + activeStates
		const exploited = active + ` AND f.kev`
		const late = active + ` AND f.sla_due_date < $3 AND f.sla_paused_at IS NULL`
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE `+exploited+`), count(*) FILTER (WHERE `+late+`) FROM finding f WHERE f.tenant_id = $1`+ofApps,
			tenantID, apps, now).Scan(&r.ExploitedTotal, &r.OverdueTotal); err != nil {
			return err
		}
		for _, l := range []struct {
			into         *[]domain.ReportFinding
			where, order string
			limit        int
		}{
			{&r.Exploited, exploited, `f.risk_score DESC, f.sla_due_date NULLS LAST, f.id`, reportLines},
			{&r.Overdue, late, `f.sla_due_date, f.risk_score DESC, f.id`, reportLines},
			// Those of the two lists above are not said twice, so there are ten others among these.
			{&r.Top, active, `f.risk_score DESC, f.sla_due_date NULLS LAST, f.id`, 3 * reportLines},
		} {
			fs, err := reportRows(ctx, tx, tenantID, apps, l.where, l.order, l.limit, now)
			if err != nil {
				return err
			}
			*l.into = fs
		}

		sums, err := tx.Query(ctx, `SELECT `+summaryCols+`
			FROM application a
			LEFT JOIN finding f ON f.tenant_id = a.tenant_id AND f.application_id = a.id AND f.state IN `+activeStates+`
			WHERE a.tenant_id = $1 AND ($2::uuid[] IS NULL OR a.id = ANY($2))
			GROUP BY a.id ORDER BY coalesce(max(f.risk_score), 0) DESC, a.name`, tenantID, apps)
		if err != nil {
			return err
		}
		r.Applications, err = pgx.CollectRows(sums, func(row pgx.CollectableRow) (a domain.ReportApplication, err error) {
			a.AppSummary, err = scanSummary(row)
			return a, err
		})
		if err != nil {
			return err
		}
		r.Accepted, err = reportAccepted(ctx, tx, tenantID, apps, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, a := range r.Applications {
		r.Assets += a.AssetCount
		for b, n := range a.Open {
			r.Open[b] += n
		}
		if a.LastScan == nil || a.LastScan.Before(now.AddDate(0, 0, -14)) {
			r.NotScanned++
		}
	}
	r.Posture = risk.CalculatePostureScore(r.Open, r.Assets, r.SLA.Adherence, r.NotScanned)
	r.Loss = risk.PostureLoss(r.Open, r.Assets, r.SLA.Adherence, r.NotScanned)
	if err := s.reportApplications(ctx, tenantID, r, from, now); err != nil {
		return nil, err
	}
	if err := s.reportFixes(ctx, r); err != nil {
		return nil, err
	}
	feeds, err := s.ListFeedStates(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range feeds {
		if f.LastSync == nil && f.Status != "error" {
			continue // it is not in use
		}
		row := domain.ReportFeed{Records: f.Records, Synced: f.LastSync}
		row.Name, row.Gives = report.FeedName(f.Feed)
		if f.Status == "error" && f.Error != nil {
			row.Error = *f.Error
		}
		r.Feeds = append(r.Feeds, row)
	}
	// A campaign of one application is of that one; one of the whole tenant is in the reports about all of it.
	r.Campaigns, err = s.findingGroups(ctx, tenantID, `g.due_on IS NOT NULL AND g.closed_at IS NULL AND ($2::uuid[] IS NULL OR g.application_id = ANY($2)) ORDER BY g.due_on, g.name LIMIT 20`, apps)
	return r, err
}

// ScheduledReport is a ScheduledReport resource of a tenant that is in force.
type ScheduledReport struct {
	TenantID uuid.UUID
	Source   string // namespace/name
	Spec     []byte
	// Since is when it was last due, or since when it counts. Zero: it has not been seen before, or has other times now.
	Since time.Time
}

// ScheduledReports lists the schedules of every tenant.
func (s *PostgresStore) ScheduledReports(ctx context.Context) ([]ScheduledReport, error) {
	// One that was deleted and is made again starts anew: what it missed in between was not asked for.
	if _, err := s.pool.Exec(ctx, `DELETE FROM report_schedule st WHERE NOT EXISTS (SELECT 1 FROM policy_object p
		WHERE p.tenant_id = st.tenant_id AND p.kind = $1 AND p.namespace || '/' || p.name = st.source)`, report.Kind); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT p.tenant_id, p.namespace || '/' || p.name, p.applied_spec, st.since
		FROM policy_object p LEFT JOIN report_schedule st ON st.tenant_id = p.tenant_id AND st.source = p.namespace || '/' || p.name
			AND st.schedule = p.applied_spec->>'schedule'
		WHERE p.kind = $1 AND p.applied_spec IS NOT NULL ORDER BY 1, 2`, report.Kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r ScheduledReport, err error) {
		var since *time.Time
		if err = row.Scan(&r.TenantID, &r.Source, &r.Spec, &since); err == nil && since != nil {
			r.Since = *since
		}
		return r, err
	})
}

// StartReportSchedule makes a schedule count from now on.
func (s *PostgresStore) StartReportSchedule(ctx context.Context, tenantID uuid.UUID, source, schedule string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO report_schedule (tenant_id, source, schedule, since) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, source) DO UPDATE SET schedule = EXCLUDED.schedule, since = EXCLUDED.since`, tenantID, source, schedule, now)
		return err
	})
}

// SaveReport keeps a report, moves its schedule on, and deletes the oldest ones of that schedule. false: somebody else made this one.
func (s *PostgresStore) SaveReport(ctx context.Context, tenantID uuid.UUID, r *domain.Report, pdf []byte) (saved bool, err error) {
	if r.Applications == nil {
		r.Applications = []string{}
	}
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO report (id, tenant_id, source, title, due_at, period_from, period_to, applications, connectors, pdf, error, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, nullif($11, ''), $12) ON CONFLICT (tenant_id, source, due_at) DO NOTHING`,
			r.ID, tenantID, r.Source, r.Title, r.DueAt, r.From, r.To, r.Applications, r.Connectors, pdf, r.Error, r.CreatedAt)
		if err != nil {
			return err
		}
		saved = tag.RowsAffected() == 1
		if _, err := tx.Exec(ctx, `UPDATE report_schedule SET since = $3 WHERE tenant_id = $1 AND source = $2 AND since < $3`, tenantID, r.Source, r.DueAt); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM report WHERE tenant_id = $1 AND source = $2 AND id NOT IN (
			SELECT id FROM report WHERE tenant_id = $1 AND source = $2 ORDER BY due_at DESC LIMIT $3)`, tenantID, r.Source, keepReports)
		return err
	})
	return saved, err
}

const reportCols = `id, source, title, due_at, period_from, period_to, applications, connectors, coalesce(length(pdf), 0), coalesce(error, ''), created_at`

func scanReport(row pgx.CollectableRow) (r domain.Report, err error) {
	err = row.Scan(&r.ID, &r.Source, &r.Title, &r.DueAt, &r.From, &r.To, &r.Applications, &r.Connectors, &r.Size, &r.Error, &r.CreatedAt)
	r.Reference = domain.ReportReference(r.ID, r.To)
	return r, err
}

// ListReports lists the reports that are kept, the newest first.
func (s *PostgresStore) ListReports(ctx context.Context, tenantID uuid.UUID) ([]domain.Report, error) {
	var out []domain.Report
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+reportCols+` FROM report WHERE tenant_id = $1 ORDER BY created_at DESC, id LIMIT 200`, tenantID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanReport)
		return err
	})
	return out, err
}

// ReportFile reads a report and its file. ErrNotFound: there is none, or it could not be made.
func (s *PostgresStore) ReportFile(ctx context.Context, tenantID, id uuid.UUID) (*domain.Report, []byte, error) {
	var r domain.Report
	var pdf []byte
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT `+reportCols+`, pdf FROM report WHERE tenant_id = $1 AND id = $2 AND pdf IS NOT NULL`, tenantID, id).
			Scan(&r.ID, &r.Source, &r.Title, &r.DueAt, &r.From, &r.To, &r.Applications, &r.Connectors, &r.Size, &r.Error, &r.CreatedAt, &pdf)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	r.Reference = domain.ReportReference(r.ID, r.To)
	return &r, pdf, err
}
