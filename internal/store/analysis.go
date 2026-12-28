package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
)

var (
	_ domain.AnalysisStore  = (*PostgresStore)(nil)
	_ matcher.AdvisoryStore = (*PostgresStore)(nil)
)

// GetSBOMByID returns one SBOM and its components.
func (s *PostgresStore) GetSBOMByID(ctx context.Context, tenantID, sbomID uuid.UUID) (*domain.SBOM, []domain.SBOMComponent, error) {
	var (
		sbom       domain.SBOM
		components []domain.SBOMComponent
	)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var depsJSON []byte
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, asset_id, ingest_run_id, format, spec_version, serial, coalesce(object_ref, ''),
			       coalesce(root_component, ''), component_count, dependencies, created_at, track
			  FROM sbom WHERE tenant_id = $1 AND id = $2`, tenantID, sbomID).Scan(
			&sbom.ID, &sbom.TenantID, &sbom.AssetID, &sbom.IngestRunID, &sbom.Format, &sbom.SpecVersion,
			&sbom.Serial, &sbom.ObjectRef, &sbom.RootComponent, &sbom.ComponentCount, &depsJSON, &sbom.CreatedAt, &sbom.Track)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if len(depsJSON) > 0 {
			_ = json.Unmarshal(depsJSON, &sbom.Dependencies)
		}
		rows, err := tx.Query(ctx, `
			SELECT `+componentCols+`
			  FROM sbom_component WHERE tenant_id = $1 AND sbom_id = $2`, tenantID, sbomID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanComponent(rows)
			if err != nil {
				return err
			}
			c.TenantID, c.SBOMID = tenantID, sbomID
			components = append(components, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	return &sbom, components, nil
}

// LatestSBOMs returns the newest SBOM of every asset and track, or of one asset.
func (s *PostgresStore) LatestSBOMs(ctx context.Context, tenantID uuid.UUID, assetID *uuid.UUID) ([]domain.SBOM, error) {
	var out []domain.SBOM
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (asset_id, track) id, tenant_id, asset_id, ingest_run_id, format, component_count, created_at, track
			  FROM sbom WHERE tenant_id = $1 AND ($2::uuid IS NULL OR asset_id = $2)
			 ORDER BY asset_id, track, created_at DESC, id`, tenantID, assetID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b domain.SBOM
			if err := rows.Scan(&b.ID, &b.TenantID, &b.AssetID, &b.IngestRunID, &b.Format, &b.ComponentCount, &b.CreatedAt, &b.Track); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// ClaimSBOMAnalysis records a pending analysis. It does nothing, and says so, when one is pending or running for the same SBOM
// and analyzer and is younger than staleAfter: a crash that left a row behind frees it after that time.
func (s *PostgresStore) ClaimSBOMAnalysis(ctx context.Context, a domain.SBOMAnalysis, staleAfter time.Duration) (bool, error) {
	claimed := false
	err := s.withTenantTx(ctx, a.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO sbom_analysis (tenant_id, sbom_id, analyzer_kind, analyzer_scope, analyzer_namespace, analyzer_name, state, trigger, last_manual_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, CASE WHEN $7 = 'manual' THEN NOW() END)
			ON CONFLICT (tenant_id, sbom_id, analyzer_kind, analyzer_scope, analyzer_namespace, analyzer_name) DO UPDATE
			   SET state = 'pending', trigger = EXCLUDED.trigger, attempts = 0, error = '', components = 0, findings = 0, created = 0, closed = 0,
			       started_at = NULL, finished_at = NULL, created_at = NOW(), updated_at = NOW(),
			       last_manual_at = CASE WHEN EXCLUDED.trigger = 'manual' THEN NOW() ELSE sbom_analysis.last_manual_at END
			 WHERE sbom_analysis.state NOT IN ('pending', 'running')
			    OR sbom_analysis.updated_at < NOW() - make_interval(secs => $8)`,
			a.TenantID, a.SBOMID, a.Analyzer.Kind, a.Analyzer.Scope, a.Analyzer.Namespace, a.Analyzer.Name, string(a.Trigger), staleAfter.Seconds())
		if err != nil {
			return err
		}
		claimed = tag.RowsAffected() == 1
		return nil
	})
	return claimed, err
}

// SaveSBOMAnalysis writes the state of a claimed analysis.
func (s *PostgresStore) SaveSBOMAnalysis(ctx context.Context, a domain.SBOMAnalysis) error {
	return s.withTenantTx(ctx, a.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE sbom_analysis
			   SET state = $7, attempts = $8, error = $9, components = $10, findings = $11, created = $12, closed = $13,
			       started_at = $14, finished_at = $15, input_digest = $16, updated_at = NOW()
			 WHERE tenant_id = $1 AND sbom_id = $2 AND analyzer_kind = $3 AND analyzer_scope = $4 AND analyzer_namespace = $5 AND analyzer_name = $6`,
			a.TenantID, a.SBOMID, a.Analyzer.Kind, a.Analyzer.Scope, a.Analyzer.Namespace, a.Analyzer.Name,
			string(a.State), a.Attempts, a.Error, a.Components, a.Findings, a.Created, a.Closed, a.StartedAt, a.FinishedAt, a.InputDigest)
		return err
	})
}

// SaveSBOMAnalysisIfStartedAt writes a claimed analysis only if its started_at still matches expectedStartedAt.
// This fences out stale workers whose claim was freed and re-claimed by another attempt.
func (s *PostgresStore) SaveSBOMAnalysisIfStartedAt(ctx context.Context, a domain.SBOMAnalysis, expectedStartedAt time.Time) (bool, error) {
	updated := false
	err := s.withTenantTx(ctx, a.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE sbom_analysis
			   SET state = $7, attempts = $8, error = $9, components = $10, findings = $11, created = $12, closed = $13,
			       started_at = $14, finished_at = $15, input_digest = $16, updated_at = NOW()
			 WHERE tenant_id = $1 AND sbom_id = $2 AND analyzer_kind = $3 AND analyzer_scope = $4 AND analyzer_namespace = $5 AND analyzer_name = $6
			   AND state = 'running' AND started_at = $17`,
			a.TenantID, a.SBOMID, a.Analyzer.Kind, a.Analyzer.Scope, a.Analyzer.Namespace, a.Analyzer.Name,
			string(a.State), a.Attempts, a.Error, a.Components, a.Findings, a.Created, a.Closed, a.StartedAt, a.FinishedAt, a.InputDigest, expectedStartedAt)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected() == 1
		return nil
	})
	return updated, err
}

// SaveSBOMAnalysisIfNotRunning writes a claimed or settled analysis only if another worker is not currently running it.
// This prevents a stale worker resuming at the start of Run from overwriting a newer active claim's started_at token.
func (s *PostgresStore) SaveSBOMAnalysisIfNotRunning(ctx context.Context, a domain.SBOMAnalysis) (bool, error) {
	updated := false
	err := s.withTenantTx(ctx, a.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE sbom_analysis
			   SET state = $7, attempts = $8, error = $9, components = $10, findings = $11, created = $12, closed = $13,
			       started_at = $14, finished_at = $15, input_digest = $16, updated_at = NOW()
			 WHERE tenant_id = $1 AND sbom_id = $2 AND analyzer_kind = $3 AND analyzer_scope = $4 AND analyzer_namespace = $5 AND analyzer_name = $6
			   AND state <> 'running'`,
			a.TenantID, a.SBOMID, a.Analyzer.Kind, a.Analyzer.Scope, a.Analyzer.Namespace, a.Analyzer.Name,
			string(a.State), a.Attempts, a.Error, a.Components, a.Findings, a.Created, a.Closed, a.StartedAt, a.FinishedAt, a.InputDigest)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected() == 1
		return nil
	})
	return updated, err
}

// GetSBOMAnalysis returns the record of an analysis, or ErrNotFound.
func (s *PostgresStore) GetSBOMAnalysis(ctx context.Context, tenantID, sbomID uuid.UUID, ref domain.AnalyzerRef) (*domain.SBOMAnalysis, error) {
	var a domain.SBOMAnalysis
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var state, trigger string
		err := tx.QueryRow(ctx, `
			SELECT state, trigger, attempts, error, components, findings, created, closed, started_at, finished_at, created_at, updated_at, input_digest
			  FROM sbom_analysis
			 WHERE tenant_id = $1 AND sbom_id = $2 AND analyzer_kind = $3 AND analyzer_scope = $4 AND analyzer_namespace = $5 AND analyzer_name = $6`,
			tenantID, sbomID, ref.Kind, ref.Scope, ref.Namespace, ref.Name).Scan(
			&state, &trigger, &a.Attempts, &a.Error, &a.Components, &a.Findings, &a.Created, &a.Closed, &a.StartedAt, &a.FinishedAt, &a.CreatedAt, &a.UpdatedAt, &a.InputDigest)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		a.State, a.Trigger = domain.AnalysisState(state), domain.AnalysisTrigger(trigger)
		return err
	})
	if err != nil {
		return nil, err
	}
	a.TenantID, a.SBOMID, a.Analyzer = tenantID, sbomID, ref
	return &a, nil
}

// ListSBOMAnalyses returns the records of all analyses for one SBOM.
func (s *PostgresStore) ListSBOMAnalyses(ctx context.Context, tenantID, sbomID uuid.UUID) ([]domain.SBOMAnalysis, error) {
	var out []domain.SBOMAnalysis
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT analyzer_kind, analyzer_scope, analyzer_namespace, analyzer_name,
			       state, trigger, attempts, error, components, findings, created, closed,
			       started_at, finished_at, created_at, updated_at, last_manual_at
			  FROM sbom_analysis
			 WHERE tenant_id = $1 AND sbom_id = $2
			 ORDER BY analyzer_name ASC`, tenantID, sbomID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				a              domain.SBOMAnalysis
				state, trigger string
			)
			a.TenantID, a.SBOMID = tenantID, sbomID
			if err := rows.Scan(&a.Analyzer.Kind, &a.Analyzer.Scope, &a.Analyzer.Namespace, &a.Analyzer.Name,
				&state, &trigger, &a.Attempts, &a.Error, &a.Components, &a.Findings, &a.Created, &a.Closed,
				&a.StartedAt, &a.FinishedAt, &a.CreatedAt, &a.UpdatedAt, &a.LastManualAt); err != nil {
				return err
			}
			a.State, a.Trigger = domain.AnalysisState(state), domain.AnalysisTrigger(trigger)
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ListDueSBOMs returns the newest SBOMs this analyzer has not analysed since the cutoffs, those it never analysed first, then the
// oldest analysis. An analysis in flight is not due.
func (s *PostgresStore) ListDueSBOMs(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, completedBefore, failedBefore time.Time, limit int) ([]uuid.UUID, error) {
	return s.dueSBOMs(ctx, tenantID, ref, nil, completedBefore, failedBefore, limit)
}

// ListDuePolicySBOMs is ListDueSBOMs for a component policy (D202): an SBOM last evaluated with another digest is due
// as well, whenever that was.
func (s *PostgresStore) ListDuePolicySBOMs(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, digest string, completedBefore, failedBefore time.Time, limit int) ([]uuid.UUID, error) {
	return s.dueSBOMs(ctx, tenantID, ref, &digest, completedBefore, failedBefore, limit)
}

func (s *PostgresStore) dueSBOMs(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, digest *string, completedBefore, failedBefore time.Time, limit int) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH latest AS (
			    SELECT DISTINCT ON (asset_id, track) id FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC, id
			)
			SELECT l.id
			  FROM latest l
			  LEFT JOIN sbom_analysis a ON a.tenant_id = $1 AND a.sbom_id = l.id
			       AND a.analyzer_kind = $2 AND a.analyzer_scope = $3 AND a.analyzer_namespace = $4 AND a.analyzer_name = $5
			 WHERE a.sbom_id IS NULL
			    OR (a.state IN ('completed', 'cancelled', 'not_applicable') AND COALESCE(a.finished_at, a.updated_at) < $6)
			    OR (a.state IN ('failed', 'timed_out') AND COALESCE(a.finished_at, a.updated_at) < $7)
			    OR (a.state NOT IN ('pending', 'running') AND a.input_digest <> $9::text)
			 ORDER BY COALESCE(a.finished_at, a.updated_at, 'epoch'::timestamptz), l.id
			 LIMIT $8`,
			tenantID, ref.Kind, ref.Scope, ref.Namespace, ref.Name, completedBefore, failedBefore, limit, digest)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}

// CountAnalysesInFlight counts the analyses pending or running in every tenant. It reads across tenants, so it needs the system role.
func (s *PostgresStore) CountAnalysesInFlight(ctx context.Context, staleAfter time.Duration) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM sbom_analysis
		 WHERE state IN ('pending', 'running') AND updated_at >= NOW() - make_interval(secs => $1)`, staleAfter.Seconds()).Scan(&n)
	return n, err
}

// FindCandidatesByPurlBase returns the advisories that name any of the package URLs (without version), from the affected ranges the OSV
// feed loaded. A range with no "introduced" starts at the first version; one with neither "fixed" nor a limit has no end. A withdrawn
// advisory is left out. A row of range type VERSIONS lists the exact versions that are affected. The vulnerability table has a CVSS
// score but no severity word, so the matcher takes the severity from the score.
//
// An advisory of a distribution about several CVEs is kept under its own id and lists them. It gives one advisory for each CVE, with
// the CVE's own text and score, because a finding is about one vulnerability (D215). An advisory with a CVE for its id is about that
// one, whatever else its row lists. A row that names its own CVEs concerns only those (D216).
func (s *PostgresStore) FindCandidatesByPurlBase(ctx context.Context, purlBases []string) ([]matcher.Advisory, error) {
	if len(purlBases) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT coalesce(about.cve, va.vulnerability_id), va.source_id, va.ecosystem, va.package_name, va.purl_base, va.range_type,
		       coalesce(va.introduced, ''), coalesce(va.fixed, ''), coalesce(va.last_affected, ''), va.versions,
		       coalesce(CASE WHEN about.cve IS NULL THEN v.summary ELSE c.summary END, ''),
		       coalesce(CASE WHEN about.cve IS NULL THEN v.description ELSE c.description END, ''),
		       coalesce(c.cvss_best_score, v.cvss_best_score, 0)::float8,
		       coalesce(CASE WHEN c.cvss_best_score IS NULL THEN v.cvss_best_vector ELSE c.cvss_best_vector END, '')
		  FROM vulnerability_affected va
		  LEFT JOIN vulnerability v ON v.id = va.vulnerability_id
		  LEFT JOIN LATERAL (SELECT a AS cve FROM unnest(v.aliases) a WHERE a LIKE 'CVE-%' AND va.vulnerability_id NOT LIKE 'CVE-%'
		                       AND (va.cves IS NULL OR a = ANY(va.cves))) about ON TRUE
		  LEFT JOIN vulnerability c ON c.id = about.cve
		 WHERE va.purl_base = ANY($1) AND va.withdrawn IS NULL AND va.range_type IN ('SEMVER', 'ECOSYSTEM', 'VERSIONS')`, purlBases)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []matcher.Advisory
	for rows.Next() {
		var (
			a                      matcher.Advisory
			sourceID, lastAffected string
			versions               []string
			purl                   *string
		)
		if err := rows.Scan(&a.ID, &sourceID, &a.Ecosystem, &a.PackageName, &purl, &a.RangeType, &a.Introduced, &a.Fixed, &lastAffected, &versions,
			&a.Summary, &a.Description, &a.CVSSScore, &a.CVSSVector); err != nil {
			return nil, err
		}
		if purl != nil {
			a.PurlBase = *purl
		}
		// Exclude synthetic nvd:<CVE> source_id values: they key NVD-owned rows for replacement, not real aliases like GHSA-*.
		if sourceID != "" && sourceID != a.ID && !strings.HasPrefix(sourceID, "nvd:") {
			a.Aliases = []string{sourceID}
		}
		a.LastAffected, a.Versions = lastAffected, versions
		out = append(out, a)
	}
	return out, rows.Err()
}

// FixedVersionKey identifies one (vulnerability, package, installed version) pair needing a fix fallback from vulnerability_affected.
type FixedVersionKey struct {
	VulnerabilityID  string
	PurlBase         string
	InstalledVersion string
}

// FixedVersionReader resolves missing fix versions directly from synced OSV/NVD affected ranges without mutating scanner findings.
type FixedVersionReader interface {
	FixedVersions(ctx context.Context, keys []FixedVersionKey) (map[FixedVersionKey]string, error)
}

var _ FixedVersionReader = (*PostgresStore)(nil)

// FixedVersions looks up the lowest fixed version strictly above InstalledVersion from vulnerability_affected.
func (s *PostgresStore) FixedVersions(ctx context.Context, keys []FixedVersionKey) (map[FixedVersionKey]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	vulnSet := map[string]bool{}
	purlSet := map[string]bool{}
	var vulns, purls []string
	for _, k := range keys {
		if k.VulnerabilityID == "" || k.PurlBase == "" || k.InstalledVersion == "" {
			continue
		}
		if !vulnSet[k.VulnerabilityID] {
			vulnSet[k.VulnerabilityID] = true
			vulns = append(vulns, k.VulnerabilityID)
		}
		if !purlSet[k.PurlBase] {
			purlSet[k.PurlBase] = true
			purls = append(purls, k.PurlBase)
		}
	}
	if len(vulns) == 0 || len(purls) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT va.vulnerability_id, va.source_id, va.purl_base, va.ecosystem, va.range_type, coalesce(va.introduced, ''), coalesce(va.fixed, '')
		  FROM vulnerability_affected va
		 WHERE (va.vulnerability_id = ANY($1) OR va.source_id = ANY($1))
		   AND va.purl_base = ANY($2)
		   AND va.withdrawn IS NULL
		   AND va.fixed IS NOT NULL AND va.fixed <> ''
		   AND va.range_type IN ('SEMVER', 'ECOSYSTEM')`, vulns, purls)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type vp struct{ vid, purl string }
	byVP := map[vp][]matcher.Advisory{}
	for rows.Next() {
		var a matcher.Advisory
		var sourceID string
		if err := rows.Scan(&a.ID, &sourceID, &a.PurlBase, &a.Ecosystem, &a.RangeType, &a.Introduced, &a.Fixed); err != nil {
			return nil, err
		}
		k := vp{a.ID, a.PurlBase}
		byVP[k] = append(byVP[k], a)
		// Index real advisory source_ids (e.g. GHSA-*) as lookup keys too, skipping synthetic nvd:<CVE> keys.
		if sourceID != "" && sourceID != a.ID && !strings.HasPrefix(sourceID, "nvd:") {
			ks := vp{sourceID, a.PurlBase}
			byVP[ks] = append(byVP[ks], a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return pickFixedVersions(keys, func(vid, purl string) []matcher.Advisory {
		return byVP[vp{vid, purl}]
	}), nil
}

func pickFixedVersions(keys []FixedVersionKey, lookup func(vid, purl string) []matcher.Advisory) map[FixedVersionKey]string {
	out := map[FixedVersionKey]string{}
	for _, k := range keys {
		best := ""
		for _, a := range lookup(k.VulnerabilityID, k.PurlBase) {
			if a.Fixed == "" || !a.Affects(k.InstalledVersion) {
				continue
			}
			if matcher.CompareVersions(a.Fixed, k.InstalledVersion) <= 0 {
				continue
			}
			if best == "" || matcher.CompareVersions(a.Fixed, best) < 0 {
				best = a.Fixed
			}
		}
		if best != "" {
			out[k] = best
		}
	}
	return out
}

var _ domain.ParserRunStore = (*PostgresStore)(nil)

// LastRunByParser returns, for each parser that has read something for the tenant, its last run and the last time it completed. The analyses an
// analyzer merges are not a parser's work and are left out.
func (s *PostgresStore) LastRunByParser(ctx context.Context, tenantID uuid.UUID) (map[string]domain.ParserLastRun, error) {
	out := map[string]domain.ParserLastRun{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT format,
			       (array_agg(id ORDER BY created_at DESC))[1],
			       (array_agg(status ORDER BY created_at DESC))[1],
			       (array_agg(coalesce(error, '') ORDER BY created_at DESC))[1],
			       max(created_at),
			       max(created_at) FILTER (WHERE status IN ('completed', 'completed_with_errors'))
			  FROM ingest_run WHERE tenant_id = $1 AND format <> 'sbom-analysis' GROUP BY format`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				format, status, errText string
				id                      uuid.UUID
				at                      time.Time
				ok                      *time.Time
			)
			if err := rows.Scan(&format, &id, &status, &errText, &at, &ok); err != nil {
				return err
			}
			out[format] = domain.ParserLastRun{RunID: id, Status: domain.IngestRunStatus(status), Error: errText, At: at, LastSuccess: ok}
		}
		return rows.Err()
	})
	return out, err
}
