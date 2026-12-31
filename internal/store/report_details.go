package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/report"
	"rampart/internal/risk"
)

// What a report says about each application and each finding (D284).

// ages counts what is open by how long ago it was first seen.
func ages(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, apps []uuid.UUID, now time.Time, into *[4]map[string]int) error {
	for i := range into {
		into[i] = map[string]int{}
	}
	limits := domain.ReportAges
	rows, err := tx.Query(ctx, `SELECT CASE WHEN f.first_seen >= $3::timestamptz - make_interval(days => $4) THEN 0
				WHEN f.first_seen >= $3::timestamptz - make_interval(days => $5) THEN 1
				WHEN f.first_seen >= $3::timestamptz - make_interval(days => $6) THEN 2 ELSE 3 END,
			coalesce(nullif(f.risk_band, ''), 'low'), count(*)
		FROM finding f WHERE f.tenant_id = $1`+ofApps+` AND f.state IN `+activeStates+` GROUP BY 1, 2`, tenantID, apps, now, limits[0], limits[1], limits[2])
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var step, n int
		var band string
		if err := rows.Scan(&step, &band, &n); err != nil {
			return err
		}
		into[step][band] = n
	}
	return rows.Err()
}

// reportRows reads findings as a report prints them. where and order are about finding f; $3 is now.
func reportRows(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, apps []uuid.UUID, where, order string, limit int, now time.Time) ([]domain.ReportFinding, error) {
	rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding f WHERE f.tenant_id = $1`+ofApps+` AND $3::timestamptz IS NOT NULL AND `+where+`
		ORDER BY `+order+` LIMIT $4`, tenantID, apps, now, limit)
	if err != nil {
		return nil, err
	}
	fs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*domain.Finding, error) { return scanFinding(row) })
	if err != nil || len(fs) == 0 {
		return nil, err
	}
	names, assets := map[uuid.UUID]string{}, map[uuid.UUID]string{}
	for _, f := range fs {
		names[f.ApplicationID], assets[f.AssetID] = "", ""
	}
	for _, q := range []struct {
		sql  string
		into map[uuid.UUID]string
	}{
		{`SELECT id, name FROM application WHERE tenant_id = $1 AND id = ANY($2)`, names},
		{`SELECT id, key FROM asset WHERE tenant_id = $1 AND id = ANY($2)`, assets},
	} {
		ids := make([]uuid.UUID, 0, len(q.into))
		for id := range q.into {
			ids = append(ids, id)
		}
		rows, err := tx.Query(ctx, q.sql, tenantID, ids)
		if err != nil {
			return nil, err
		}
		var id uuid.UUID
		var name string
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { q.into[id] = name; return nil }); err != nil {
			return nil, err
		}
	}
	out := make([]domain.ReportFinding, len(fs))
	for i, f := range fs {
		out[i] = reportFinding(f, names[f.ApplicationID], assets[f.AssetID])
	}
	return out, nil
}

func reportFinding(f *domain.Finding, app, asset string) domain.ReportFinding {
	r := domain.ReportFinding{ID: f.ID, Title: f.Title, Band: cmp.Or(string(f.RiskBand), "low"), Score: f.RiskScore, Application: app, Due: f.SLADue, Paused: f.SLAPausedAt != nil,
		Severity: string(f.Severity), Tool: report.ToolName(f.RuleScannerFamily), Rule: f.RuleID, Kind: string(f.Category), FirstSeen: f.FirstSeen, Exploited: f.KEV,
		Place: placeOf(f.Location, asset), Stored: f}
	if f.VulnerabilityID != nil {
		r.CVE = *f.VulnerabilityID
	}
	if p := f.Location.Package; p != nil {
		r.Package = strings.TrimSpace(cmp.Or(p.ComponentName, p.PurlBase) + " " + p.InstalledVersion)
		r.Fixed = p.FixedVersion
	}
	return r
}

// placeOf is where a finding is, as a person would look for it. asset is what was scanned.
func placeOf(l domain.Location, asset string) string {
	switch {
	case l.Code != nil && l.Code.FilePath != "" && l.Code.StartLine > 0:
		return fmt.Sprintf("%s:%d", l.Code.FilePath, l.Code.StartLine)
	case l.Code != nil && l.Code.FilePath != "":
		return l.Code.FilePath
	case l.Web != nil && l.Web.NormalizedURL != "":
		return strings.TrimSpace(l.Web.Method + " " + l.Web.NormalizedURL)
	case l.Resource != nil && cmp.Or(l.Resource.Address, l.Resource.Key) != "":
		return cmp.Or(l.Resource.Address, l.Resource.Key)
	case l.Image != "":
		return l.Image
	case l.Package != nil && l.Package.ManifestPath != "":
		return l.Package.ManifestPath
	}
	return asset
}

// reportFixes looks up the version that repairs a package where the scanner named none, as the page of a finding does.
func (s *PostgresStore) reportFixes(ctx context.Context, r *domain.ReportFacts) error {
	lists := [][]domain.ReportFinding{r.Exploited, r.Overdue, r.Top}
	for _, a := range r.Applications {
		lists = append(lists, a.Findings)
	}
	key := func(f *domain.ReportFinding) (FixedVersionKey, bool) {
		p := f.Stored.Location.Package
		if f.Fixed != "" || p == nil || f.CVE == "" || p.PurlBase == "" || p.InstalledVersion == "" {
			return FixedVersionKey{}, false
		}
		return NewFixedVersionKey(f.CVE, p.Purl, p.PurlBase, p.InstalledVersion), true
	}
	var keys []FixedVersionKey
	for _, fs := range lists {
		for i := range fs {
			if k, ok := key(&fs[i]); ok {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		return nil
	}
	fixes, err := s.FixedVersions(ctx, keys)
	if err != nil {
		return err
	}
	for _, fs := range lists {
		for i := range fs {
			if k, ok := key(&fs[i]); ok {
				fs[i].Fixed = fixes[k]
			}
		}
	}
	return nil
}

// reportAccepted lists the risks that are accepted now, those that end first at the top. Of an acceptance about several applications only
// the findings of those in the report are counted.
func reportAccepted(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, apps []uuid.UUID, now time.Time) ([]domain.ReportAcceptance, error) {
	rows, err := tx.Query(ctx, `SELECT ra.justification, ra.owner, coalesce(ra.approver, ''), ra.expires_at, count(*),
			min(CASE f.risk_band WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END)
		FROM risk_acceptance ra
		JOIN risk_acceptance_finding rf ON rf.tenant_id = ra.tenant_id AND rf.risk_acceptance_id = ra.id
		JOIN finding f ON f.tenant_id = rf.tenant_id AND f.id = rf.finding_id AND f.risk_acceptance_id = ra.id
		WHERE ra.tenant_id = $1`+ofApps+` AND ra.status = 'approved' AND ra.expires_at > $3
		GROUP BY ra.id ORDER BY ra.expires_at, ra.id LIMIT $4`, tenantID, apps, now, reportAcceptances)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (a domain.ReportAcceptance, err error) {
		var worst int
		err = row.Scan(&a.Reason, &a.Owner, &a.Approver, &a.Until, &a.Findings, &worst)
		a.Worst = domain.Bands[worst]
		return a, err
	})
}

// reportApplications adds the team, what was tested, the tools and the findings to the applications of a report.
func (s *PostgresStore) reportApplications(ctx context.Context, tenantID uuid.UUID, r *domain.ReportFacts, from, now time.Time) error {
	if len(r.Applications) == 0 {
		return nil
	}
	teams, err := s.ListCoverageApplications(ctx, tenantID)
	if err != nil {
		return err
	}
	team := map[uuid.UUID]string{}
	for _, t := range teams {
		team[t.ApplicationID] = t.Team
	}
	listed := min(len(r.Applications), reportApps)
	each := max(reportLines, reportFindings/listed)
	for i := range r.Applications {
		a := &r.Applications[i]
		a.Team = team[a.ID]
		if i >= listed {
			continue
		}
		a.Listed = true
		d, err := s.ApplicationDetail(ctx, tenantID, a.ID)
		if err != nil {
			return err
		}
		a.Loss = risk.PostureLoss(a.Open, a.AssetCount, nil, 0)
		declared := compliance.DeclaredCategories(ctx, s, tenantID, d.FamilyCategories)
		for _, c := range compliance.ScanCoverage(*d, declared) {
			a.Kinds = append(a.Kinds, reportKind(c))
		}
		err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
			if a.Sources, err = reportSources(ctx, tx, tenantID, a.ID, declared, from); err != nil {
				return err
			}
			if a.Assets, err = reportAssets(ctx, tx, tenantID, a.ID, declared, now); err != nil {
				return err
			}
			a.Findings, err = reportRows(ctx, tx, tenantID, []uuid.UUID{a.ID}, `f.state IN `+activeStates, `f.risk_score DESC, f.rule_id, f.id`, each, now)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// reportAssets reads which assets of an application were not tested for all that they should be, those that nothing ever looked at first.
func reportAssets(ctx context.Context, tx pgx.Tx, tenantID, appID uuid.UUID, declared map[string][]string, now time.Time) (*domain.ReportAssets, error) {
	rows, err := tx.Query(ctx, `
		WITH l AS (
			SELECT sc.asset_id, sc.scanner_family, max(r.created_at) AS at
			FROM asset a JOIN ingest_run_scope sc ON sc.tenant_id = a.tenant_id AND sc.asset_id = a.id
			JOIN ingest_run r ON r.tenant_id = sc.tenant_id AND r.id = sc.ingest_run_id
			WHERE a.tenant_id = $1 AND a.application_id = $2 AND a.active AND r.status IN ('completed', 'completed_with_errors')
			GROUP BY 1, 2
		)
		SELECT coalesce(nullif(a.display_name, ''), a.key), a.type, max(l.at), coalesce(array_agg(l.scanner_family) FILTER (WHERE l.at >= $3), '{}')
		FROM asset a LEFT JOIN l ON l.asset_id = a.id
		WHERE a.tenant_id = $1 AND a.application_id = $2 AND a.active
		GROUP BY a.id ORDER BY max(l.at) NULLS FIRST, a.key`, tenantID, appID, now.AddDate(0, 0, -domain.ReportAssetDays))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &domain.ReportAssets{}
	for rows.Next() {
		var a domain.ReportAsset
		var families []string
		if err := rows.Scan(&a.Name, &a.Type, &a.Last, &families); err != nil {
			return nil, err
		}
		out.Total++
		missing, ok := compliance.Untested(domain.AssetType(a.Type), families, declared)
		if ok {
			continue
		}
		if out.Lacking++; len(out.Gaps) < reportGaps {
			a.Missing = missing
			out.Gaps = append(out.Gaps, a)
		}
	}
	return out, rows.Err()
}

func reportKind(c compliance.KindCoverage) domain.ReportKind {
	k := domain.ReportKind{Kind: c.Category, Open: c.Open, Last: c.LastScan, State: domain.KindClean}
	switch {
	case domain.Total(c.Open) > 0:
		k.State = domain.KindOpen
	case c.LastScan == nil:
		k.State = domain.KindNone
	case c.Unconfirmed:
		k.State = domain.KindUnsure
	}
	return k
}

// reportSources reads which tools reported about an application. A tool that comes through two scan sources has two rows: one of them can
// have stopped. What was read well decides the time and the version; a later report that could not be read is told with it.
func reportSources(ctx context.Context, tx pgx.Tx, tenantID, appID uuid.UUID, declared map[string][]string, from time.Time) ([]domain.ReportSource, error) {
	rows, err := tx.Query(ctx, `
		WITH r AS (
			SELECT r.*, coalesce(sc.family, r.scanner_family) AS family, r.status IN ('completed', 'completed_with_errors') AS ok
			FROM ingest_run r
			LEFT JOIN LATERAL (SELECT DISTINCT s.scanner_family AS family FROM ingest_run_scope s WHERE s.tenant_id = r.tenant_id AND s.ingest_run_id = r.id) sc ON TRUE
			WHERE r.tenant_id = $1 AND r.application_id = $2 AND r.status IN ('completed', 'completed_with_errors', 'failed')
		)
		SELECT r.family, r.format, coalesce(s.name, ''),
			coalesce((array_agg(r.scanner_version ORDER BY r.created_at DESC) FILTER (WHERE r.ok AND r.scanner_version <> ''))[1], ''), -- a report without a finding names no version
			(array_agg(r.scan_finished ORDER BY r.created_at DESC) FILTER (WHERE r.ok))[1],
			max(r.created_at) FILTER (WHERE r.ok),
			count(DISTINCT r.id) FILTER (WHERE r.ok AND r.created_at >= $3),
			max(r.created_at) FILTER (WHERE NOT r.ok),
			coalesce((array_agg(coalesce(r.error, '') ORDER BY r.created_at DESC) FILTER (WHERE NOT r.ok))[1], ''),
			bool_or(EXISTS (SELECT 1 FROM sbom b WHERE b.tenant_id = r.tenant_id AND b.ingest_run_id = r.id)),
			(SELECT count(DISTINCT o.finding_id) FROM occurrence o JOIN finding f ON f.tenant_id = o.tenant_id AND f.id = o.finding_id
				WHERE o.tenant_id = $1 AND f.application_id = $2 AND f.state IN `+activeStates+` AND o.present
					AND o.scanner_family = r.family AND o.scan_source_id IS NOT DISTINCT FROM r.scan_source_id)
		FROM r LEFT JOIN scan_source s ON s.tenant_id = $1 AND s.id = r.scan_source_id
		GROUP BY r.family, r.format, r.scan_source_id, s.name
		ORDER BY 6 DESC NULLS LAST, 1, 2, 3`, tenantID, appID, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ReportSource
	at := map[string]int{}
	for rows.Next() {
		var family, format, version, reason string
		var v *string
		var s domain.ReportSource
		if err := rows.Scan(&family, &format, &s.Source, &v, &s.Scanned, &s.Received, &s.Runs, &s.Failed, &reason, &s.SBOM, &s.Open); err != nil {
			return nil, err
		}
		if v != nil {
			version = *v
		}
		s.Tool, s.Version, s.Kinds = report.ToolName(family), version, compliance.KindsOf(family, declared)
		if format != "sbom-analysis" {
			s.Parser = format
		}
		// Without a time of the scan in the upload, the time of arrival is stored for it.
		if s.Scanned != nil && s.Received != nil && s.Received.Sub(*s.Scanned) < 5*time.Second {
			s.Scanned = nil
		}
		if s.Failed != nil && (s.Received == nil || s.Failed.After(*s.Received)) {
			s.Error = cmp.Or(reason, "the reason was not recorded")
		} else {
			s.Failed = nil
		}
		// A report without a result is recorded under its parser, and one with results under the tool: both are the same tool.
		k := strings.Join([]string{compliance.CanonicalFamily(strings.ToLower(s.Tool)), format, s.Source}, "\x00")
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, s)
			continue
		}
		// The rows come with the newest report first, so the one that is there already is the newer one.
		o := &out[i]
		o.Runs, o.Open, o.SBOM = o.Runs+s.Runs, o.Open+s.Open, o.SBOM || s.SBOM
		o.Version = cmp.Or(o.Version, s.Version)
		for _, kind := range s.Kinds {
			if !slices.Contains(o.Kinds, kind) {
				o.Kinds = append(slices.Clone(o.Kinds), kind)
			}
		}
		if o.Failed == nil && s.Failed != nil && (o.Received == nil || s.Failed.After(*o.Received)) {
			o.Failed, o.Error = s.Failed, s.Error
		}
	}
	return out, rows.Err()
}
