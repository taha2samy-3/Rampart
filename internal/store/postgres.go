package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"rampart/internal/query/grammar"
	"rampart/internal/query/sqlbuilder"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/auth"
	"rampart/internal/automation"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/license"
	"rampart/internal/normalize"
)

var (
	ErrNotFound = errors.New("store: record not found")
	// ErrBindingTaken: the name has an access binding in that place for another kind of subject or another identity
	// provider, or one that is managed elsewhere (D213).
	ErrBindingTaken = errors.New("store: another access binding has this name in this place")
	// ErrVersionConflict: the finding changed since the caller read it (optimistic locking, docs/11).
	ErrVersionConflict = errors.New("store: the finding was changed by someone else")
)

// PostgresStore implements store.Store on PostgreSQL 16+ with Row-Level Security (D4).
type PostgresStore struct {
	pool *pgxpool.Pool
	// tx is set only on the store handed to InTenantTx callbacks: every method
	// then runs inside that one transaction instead of opening its own (D13).
	tx       pgx.Tx
	txTenant uuid.UUID
}

// ErrCrossTenantTx is returned when a tenant-scoped transaction is asked to touch another tenant.
var ErrCrossTenantTx = errors.New("store: operation targets a different tenant than the open transaction")

// NewPostgresStore creates a PostgresStore backed by an existing pgx connection pool.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

// ConnectPostgres establishes a pooled connection to PostgreSQL using pgx, for a command or a test. The server says how
// many connections it may open (ConnectPostgresPool).
func ConnectPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	return ConnectPostgresPool(ctx, dsn, 25)
}

// ConnectPostgresPool is ConnectPostgres with at most maxConns connections open at once. A caller that finds them all in
// use waits for one here, in the process, where its own deadline holds; a proxy in front of the database that allows fewer
// makes it wait there instead, and the request fails (D257).
func ConnectPostgresPool(ctx context.Context, dsn string, maxConns int) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: failed to parse database connection URL: %w", err)
	}
	// D4: the pooled URL goes through PgBouncer in transaction mode, where
	// cached server-side prepared statements break across connections.
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	cfg.MaxConns = int32(maxConns) //nolint:gosec // the configuration allows at most 500
	cfg.MinConns = 2
	cfg.ConnConfig.Tracer = queryLog{}
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: failed to create pgx pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: failed to ping database: %w", err)
	}

	return NewPostgresStore(pool), nil
}

// Close closes the underlying pool.
func (s *PostgresStore) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

// Ping checks whether the PostgreSQL database connection is alive.
func (s *PostgresStore) Ping(ctx context.Context) error {
	if s.pool == nil {
		return errors.New("store: database pool is not connected")
	}
	return s.pool.Ping(ctx)
}

// Pool returns the underlying pgx pool.
func (s *PostgresStore) Pool() *pgxpool.Pool {
	return s.pool
}

// AutoMigrate applies migrations against the database URL (D4, D6).
func AutoMigrate(ctx context.Context, dbURL string) error {
	return MigrateUp(ctx, dbURL)
}

// withTenantTx executes a transaction with 'app.tenant_id' set locally (normative D4).
func (s *PostgresStore) withTenantTx(ctx context.Context, tenantID uuid.UUID, fn func(tx pgx.Tx) error) error {
	if tenantID == domain.NilID {
		return domain.ErrInvalidTenantID
	}

	if s.tx != nil { // already inside InTenantTx
		if tenantID != s.txTenant {
			return ErrCrossTenantTx
		}
		return fn(s.tx)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// D4: select set_config('app.tenant_id', $1, true)
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID.String()); err != nil {
		return fmt.Errorf("store: failed to set app.tenant_id: %w", err)
	}

	if err := fn(tx); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

// findingCols is the single column list for reading a finding; every reader that
// may be followed by an upsert must load all mutable columns, otherwise the
// upsert would overwrite them with zero values.
const findingCols = `id, tenant_id, finding_key, dedup_scope, asset_id, application_id, track,
	category, rule_scanner_family, rule_id, title, coalesce(description, ''),
	cwes, vulnerability_id, location, severity, tool_severity,
	coalesce(severity_override_reason, ''), coalesce(cvss_vector, ''),
	risk_score, state, coalesce(previous_state, ''), coalesce(state_reason, ''),
	detection, content_hash, weak_fingerprint, first_seen, last_seen,
	resolved_at, coalesce(resolution, ''), reopened_count, occurrence_count, version, created_at, updated_at,
	coalesce(justification, ''), coalesce(impact_statement, ''), duplicate_of_id, tags, risk_acceptance_id,
	coalesce(nullif(risk_band, ''), 'low'), kev, coalesce(epss_bucket, ''), sla_start, sla_due_date, sla_breached_at, sla_paused_at, secret_verified,
	coalesce(owner, ''), coalesce(owner_source, ''), codeowners, coalesce(team, ''), coalesce(team_source, ''), coalesce(cross_tool, ''), coalesce(correlation_key, ''), coalesce(decision, '')`

func scanFinding(row pgx.Row) (*domain.Finding, error) {
	var (
		f                                                      domain.Finding
		locationJSON                                           []byte
		category, severity, state, prevState, detection, overr string
		resolution                                             string
		band                                                   string
	)
	err := row.Scan(
		&f.ID, &f.TenantID, &f.FindingKey, &f.DedupScope, &f.AssetID, &f.ApplicationID, &f.Track,
		&category, &f.RuleScannerFamily, &f.RuleID, &f.Title, &f.Description,
		&f.CWEs, &f.VulnerabilityID, &locationJSON, &severity, &f.ToolSeverity,
		&overr, &f.CVSSVector, &f.RiskScore, &state, &prevState, &f.StateReason,
		&detection, &f.ContentHash, &f.WeakFingerprint, &f.FirstSeen, &f.LastSeen,
		&f.ResolvedAt, &resolution, &f.ReopenedCount, &f.OccurrenceCount, &f.Version, &f.CreatedAt, &f.UpdatedAt,
		&f.Justification, &f.ImpactStatement, &f.DuplicateOfID, &f.Tags, &f.RiskAcceptanceID,
		&band, &f.KEV, &f.EPSSBucket, &f.SLAStart, &f.SLADue, &f.SLABreachedAt, &f.SLAPausedAt, &f.SecretVerified,
		&f.Owner, &f.OwnerSource, &f.Codeowners, &f.Team, &f.TeamSource, &f.CrossTool, &f.CorrelationKey, &f.Decision,
	)
	if err != nil {
		return nil, err
	}
	f.Category = domain.FindingCategory(category)
	if band == "" {
		band = string(domain.SeverityLow)
	}
	f.RiskBand = domain.Severity(band)
	f.Severity = domain.Severity(severity)
	f.State = domain.FindingState(state)
	f.PreviousState = domain.FindingState(prevState)
	f.Detection = domain.DetectionStatus(detection)
	if overr != "" {
		f.SeverityOverrideReason = &overr
	}
	if resolution != "" {
		r := domain.Resolution(resolution)
		f.Resolution = &r
	}
	if len(locationJSON) > 0 {
		_ = json.Unmarshal(locationJSON, &f.Location)
	}
	return &f, nil
}

// InTenantTx runs fn in one transaction with app.tenant_id set. Every call on the
// store passed to fn joins that transaction, so a merge batch commits or rolls back
// as a unit (D13: "per batch, one transaction").
func (s *PostgresStore) InTenantTx(ctx context.Context, tenantID uuid.UUID, fn func(Store) error) error {
	if s.tx != nil {
		if tenantID != s.txTenant {
			return ErrCrossTenantTx
		}
		return fn(s)
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return fn(&PostgresStore{pool: s.pool, tx: tx, txTenant: tenantID})
	})
}

// LockScope takes the transaction-scoped advisory lock of a close scope so two runs
// on the same scope are serialised while other scopes proceed in parallel (D13).
func (s *PostgresStore) LockScope(ctx context.Context, scope CloseScope) error {
	if s.tx == nil {
		return errors.New("store: LockScope requires InTenantTx")
	}
	_, err := s.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, scope.Key())
	return err
}

// RecomputeOccurrenceCounts sets finding.occurrence_count from the rows, never by
// incrementing, so a retried batch cannot double count (D12).
func (s *PostgresStore) RecomputeOccurrenceCounts(ctx context.Context, tenantID uuid.UUID, findingIDs []uuid.UUID) error {
	if len(findingIDs) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE finding f SET occurrence_count = (
				SELECT count(*) FROM occurrence o
				WHERE o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.present)
			WHERE f.tenant_id = $1 AND f.id = ANY($2)`, tenantID, findingIDs)
		return err
	})
}

// EnsureScanSource resolves the source an upload belongs to (D10, D3). ref is a source
// id or name; empty means the tenant's built-in "default" source, which is created on
// first use. Any other unknown source is ErrNotFound: sources are configuration.
func (s *PostgresStore) EnsureScanSource(ctx context.Context, tenantID uuid.UUID, ref string) (uuid.UUID, error) {
	if ref == "" {
		ref = "default"
	}
	var id uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var q string
		var arg any = ref
		if parsed, perr := uuid.Parse(ref); perr == nil {
			q, arg = `SELECT id FROM scan_source WHERE tenant_id = $1 AND id = $2`, parsed
		} else {
			q = `SELECT id FROM scan_source WHERE tenant_id = $1 AND name = $2`
		}
		var disabled *time.Time
		err := tx.QueryRow(ctx, strings.Replace(q, "SELECT id FROM", "SELECT id, disabled_at FROM", 1), tenantID, arg).Scan(&id, &disabled)
		if err == nil && disabled != nil {
			return ErrSourceDisabled
		}
		if errors.Is(err, pgx.ErrNoRows) {
			if ref != "default" {
				return ErrNotFound
			}
			return tx.QueryRow(ctx, `
				INSERT INTO scan_source (id, tenant_id, name, type, scanner_family)
				VALUES ($1, $2, 'default', 'upload', 'generic')
				ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name
				RETURNING id`, domain.NewID(), tenantID).Scan(&id)
		}
		return err
	})
	return id, err
}

// GetFindingsByKeys retrieves existing findings within the tenant scope matching keys (D13).
func (s *PostgresStore) GetFindingsByKeys(ctx context.Context, tenantID uuid.UUID, keys []string) (map[string]*domain.Finding, error) {
	results := make(map[string]*domain.Finding)
	if len(keys) == 0 {
		return results, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding WHERE tenant_id = $1 AND finding_key = ANY($2) ORDER BY finding_key FOR UPDATE`, tenantID, keys)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			results[f.FindingKey] = f
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		// A key a finding used to have still finds it (docs/16 D11, D50): a scan that keeps reporting an
		// identifier the finding was re-keyed away from must update that finding, not create a second one.
		var missing []string
		for _, k := range keys {
			if _, ok := results[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) == 0 {
			return nil
		}
		type pair struct {
			old string
			id  uuid.UUID
		}
		var pairs []pair
		ar, err := tx.Query(ctx, `SELECT old_key, finding_id FROM finding_key_alias WHERE tenant_id = $1 AND old_key = ANY($2)`, tenantID, missing)
		if err != nil {
			return err
		}
		for ar.Next() {
			var p pair
			if err := ar.Scan(&p.old, &p.id); err != nil {
				ar.Close()
				return err
			}
			pairs = append(pairs, p)
		}
		ar.Close()
		if err := ar.Err(); err != nil {
			return err
		}
		for _, p := range pairs {
			f, err := scanFinding(tx.QueryRow(ctx, `SELECT `+findingCols+` FROM finding WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, p.id))
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			results[p.old] = f
		}
		return nil
	})
	return results, err
}

// UpsertFindings batches findings into the finding table using ON CONFLICT (D13).
func (s *PostgresStore) UpsertFindings(ctx context.Context, tenantID uuid.UUID, findings []*domain.Finding) error {
	if len(findings) == 0 {
		return nil
	}

	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO finding (
				id, tenant_id, finding_key, dedup_scope, asset_id, application_id, track,
				category, rule_scanner_family, rule_id, title, description, cwes,
				vulnerability_id, location, severity, tool_severity, severity_override_reason,
				cvss_vector, risk_score, state, previous_state, state_reason, detection,
				content_hash, weak_fingerprint, first_seen, last_seen, reopened_count,
				occurrence_count, version, created_at, updated_at, resolved_at, resolution, correlation_key,
				risk_band, kev, epss_bucket, sla_start, sla_due_date, sla_breached_at, sla_paused_at, secret_verified,
				lineage_key, justification, impact_statement, decision, purl_base, hierarchy_path
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
				$14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24,
				$25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36,
				$37, $38, $39, $40, $41, $42, $43, $44, $45, $46, $47, $48, $49,
				COALESCE((SELECT hierarchy_path FROM application WHERE id = $6), '')
			)
			ON CONFLICT (tenant_id, finding_key) DO UPDATE SET
				hierarchy_path = COALESCE(finding.hierarchy_path, (SELECT hierarchy_path FROM application WHERE id = finding.application_id)),
				last_seen = EXCLUDED.last_seen,
				correlation_key = COALESCE(EXCLUDED.correlation_key, finding.correlation_key),
				-- Findings older than D57 learn their lineage key on their next scan. Justification and impact are
				-- triage columns: only an insert (a decision carried to a new finding, D57) writes them here.
				lineage_key = COALESCE(EXCLUDED.lineage_key, finding.lineage_key),
				location = EXCLUDED.location,
				purl_base = COALESCE(EXCLUDED.purl_base, finding.purl_base),
				tool_severity = EXCLUDED.tool_severity,
				title = EXCLUDED.title,
				description = EXCLUDED.description,
				severity = CASE
					WHEN finding.severity_override_reason IS NOT NULL THEN finding.severity
					ELSE EXCLUDED.severity
				END,
				cvss_vector = COALESCE(EXCLUDED.cvss_vector, finding.cvss_vector),
				risk_score = EXCLUDED.risk_score,
				risk_band = EXCLUDED.risk_band,
				kev = EXCLUDED.kev,
				epss_bucket = EXCLUDED.epss_bucket,
				decision = EXCLUDED.decision,
				-- The merge reads these rows under FOR UPDATE and writes back what it read, or the new clock of a
				-- reactivated finding, so EXCLUDED is the truth here (nothing else can have changed them meanwhile).
				sla_start = EXCLUDED.sla_start,
				sla_due_date = EXCLUDED.sla_due_date,
				sla_breached_at = EXCLUDED.sla_breached_at,
				sla_paused_at = EXCLUDED.sla_paused_at,
				secret_verified = EXCLUDED.secret_verified,
				state = EXCLUDED.state,
				-- D237: what a policy put aside, and its tool then closed, is a duplicate no more.
				duplicate_of_id = CASE WHEN EXCLUDED.state = 'duplicate' THEN finding.duplicate_of_id END,
				cross_tool = CASE WHEN finding.cross_tool = 'aside' AND EXCLUDED.state <> 'duplicate' THEN NULL ELSE finding.cross_tool END,
				previous_state = EXCLUDED.previous_state,
				state_reason = EXCLUDED.state_reason,
				resolved_at = EXCLUDED.resolved_at,
				resolution = EXCLUDED.resolution,
				detection = EXCLUDED.detection,
				content_hash = EXCLUDED.content_hash,
				reopened_count = EXCLUDED.reopened_count,
				occurrence_count = EXCLUDED.occurrence_count,
				-- The merge engine bumps the version where something a person or a query cares about changed. A rescan
				-- that finds the same issue only moves last_seen, and must not invalidate a version an analyst holds.
				version = GREATEST(finding.version, EXCLUDED.version),
				updated_at = NOW()`

		batch := &pgx.Batch{}
		seenVuln, seenRule := map[string]bool{}, map[string]bool{}
		for _, f := range findings {
			locJSON, _ := json.Marshal(f.Location)
			if len(locJSON) == 0 || string(locJSON) == "null" {
				locJSON = []byte("{}")
			}
			now := time.Now().UTC()
			createdAt := f.CreatedAt
			if createdAt.IsZero() {
				createdAt = now
			}
			updatedAt := f.UpdatedAt
			if updatedAt.IsZero() {
				updatedAt = now
			}

			cwes := f.CWEs
			if cwes == nil {
				cwes = []int{}
			}
			var prevState *string
			if f.PreviousState != "" {
				s := string(f.PreviousState)
				prevState = &s
			}
			var cvssVec *string
			if f.CVSSVector != "" {
				s := f.CVSSVector
				cvssVec = &s
			}
			var stateReason *string
			if f.StateReason != "" {
				s := f.StateReason
				stateReason = &s
			}
			detection := string(f.Detection)
			if detection == "" {
				detection = "present"
			}
			track := f.Track
			if track == "" {
				track = "default"
			}

			var corr *string
			if f.CorrelationKey != "" {
				corr = &f.CorrelationKey
			}
			var resolution *string
			if f.Resolution != nil {
				r := string(*f.Resolution)
				resolution = &r
			}
			var purlBase string
			if f.Location.Package != nil {
				purlBase = f.Location.Package.PurlBase
			}
			batch.Queue(query,
				f.ID, f.TenantID, f.FindingKey, f.DedupScope, f.AssetID, f.ApplicationID, track,
				string(f.Category), f.RuleScannerFamily, f.RuleID, f.Title, f.Description, cwes,
				f.VulnerabilityID, locJSON, string(f.Severity), f.ToolSeverity, f.SeverityOverrideReason,
				cvssVec, f.RiskScore, string(f.State), prevState, stateReason, detection,
				f.ContentHash, f.WeakFingerprint, f.FirstSeen, f.LastSeen, f.ReopenedCount,
				f.OccurrenceCount, f.Version, createdAt, updatedAt, f.ResolvedAt, resolution, corr,
				riskBand(f), f.KEV, nonEmpty(f.EPSSBucket), f.SLAStart, f.SLADue, f.SLABreachedAt, f.SLAPausedAt, f.SecretVerified,
				nonEmpty(f.LineageKey), nonEmpty(f.Justification), nonEmpty(f.ImpactStatement), nonEmpty(f.Decision),
				nonEmpty(purlBase),
			)

			// D19: Rule and vulnerability metadata unknown to official global feeds populate tenant-local stubs.
			if f.VulnerabilityID != nil && *f.VulnerabilityID != "" && !seenVuln[*f.VulnerabilityID] {
				vulnID := *f.VulnerabilityID
				seenVuln[vulnID] = true
				batch.Queue(`
					INSERT INTO vulnerability_local (tenant_id, id, summary, description, cwes, severity)
					SELECT $1, $2, $3, $4, $5, $6
					WHERE NOT EXISTS (SELECT 1 FROM vulnerability WHERE id = $2)
					ON CONFLICT (tenant_id, id) DO NOTHING
				`, f.TenantID, vulnID, f.Title, f.Description, cwes, string(f.Severity))
			}
			if ruleKey := f.RuleScannerFamily + "\x00" + f.RuleID; f.RuleScannerFamily != "" && f.RuleID != "" && !seenRule[ruleKey] {
				seenRule[ruleKey] = true
				cat := string(f.Category)
				if cat == "" {
					cat = "sast"
				}
				batch.Queue(`
					INSERT INTO rule_local (tenant_id, scanner_family, rule_id, name, description, default_severity, cwes, category)
					SELECT $1, $2, $3, $4, $5, $6, $7, $8
					WHERE NOT EXISTS (SELECT 1 FROM rule WHERE scanner_family = $2 AND rule_id = $3)
					ON CONFLICT (tenant_id, scanner_family, rule_id) DO NOTHING
				`, f.TenantID, f.RuleScannerFamily, f.RuleID, f.Title, f.Description, string(f.Severity), cwes, cat)
			}
		}
		return sendBatch(ctx, tx, batch, "upsert findings")
	})
}

// UpsertOccurrences persists occurrences keyed by (tenant_id, finding_id, scan_source_id, occurrence_key) (D12).
func (s *PostgresStore) UpsertOccurrences(ctx context.Context, occurrences []*domain.Occurrence) error {
	if len(occurrences) == 0 {
		return nil
	}
	tenantID := occurrences[0].TenantID

	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO occurrence (
				id, tenant_id, finding_id, ingest_run_id, scan_source_id, asset_id, track,
				occurrence_key, scanner_family, scanner_name, scanner_version, tool_record_id,
				location, tool_severity, normalized, raw, present, seen_count, first_seen, last_seen
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20
			)
			ON CONFLICT (tenant_id, finding_id, scan_source_id, occurrence_key) DO UPDATE SET
				ingest_run_id = EXCLUDED.ingest_run_id,
				present = EXCLUDED.present,
				seen_count = occurrence.seen_count + 1,
				last_seen = EXCLUDED.last_seen,
				raw = COALESCE(EXCLUDED.raw, occurrence.raw),
				normalized = COALESCE(EXCLUDED.normalized, occurrence.normalized),
				tool_severity = EXCLUDED.tool_severity,
				location = EXCLUDED.location`

		batch := &pgx.Batch{}
		for _, occ := range occurrences {
			locJSON, _ := json.Marshal(occ.Location)
			if len(locJSON) == 0 || string(locJSON) == "null" {
				locJSON = []byte("{}")
			}
			seenCount := occ.SeenCount
			if seenCount <= 0 {
				seenCount = 1
			}
			var scanSourceID *uuid.UUID
			if occ.ScanSourceID != uuid.Nil {
				scanSourceID = &occ.ScanSourceID
			}
			track := occ.Track
			if track == "" {
				track = "default"
			}
			firstSeen := occ.FirstSeen
			if firstSeen.IsZero() {
				firstSeen = time.Now().UTC()
			}
			lastSeen := occ.LastSeen
			if lastSeen.IsZero() {
				lastSeen = time.Now().UTC()
			}

			batch.Queue(query,
				occ.ID, occ.TenantID, occ.FindingID, occ.IngestRunID, scanSourceID, occ.AssetID, track,
				occ.OccurrenceKey, occ.ScannerFamily, occ.ScannerName, occ.ScannerVersion, occ.ToolRecordID,
				locJSON, occ.ToolSeverity, occ.Normalized, occ.Raw, occ.Present, seenCount, firstSeen, lastSeen,
			)
		}
		return sendBatch(ctx, tx, batch, "upsert occurrences")
	})
}

// ListScopeFamilies gives the tools whose findings on an asset and track a source still reports (D236).
func (s *PostgresStore) ListScopeFamilies(ctx context.Context, tenantID, sourceID, assetID uuid.UUID, track string) ([]string, error) {
	var out []string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT scanner_family FROM occurrence
			WHERE tenant_id = $1 AND scan_source_id = $2 AND asset_id = $3 AND track = $4 AND present ORDER BY 1`, tenantID, sourceID, assetID, track)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// SetAssetActive says whether an asset is still there.
func (s *PostgresStore) SetAssetActive(ctx context.Context, tenantID, assetID uuid.UUID, active bool) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE asset SET active = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, assetID, active)
		return err
	})
}

// GetActiveScopeOccurrences retrieves present occurrences belonging to the close scope (D13).
func (s *PostgresStore) GetActiveScopeOccurrences(ctx context.Context, scope CloseScope) ([]*domain.Occurrence, error) {
	var occurrences []*domain.Occurrence

	err := s.withTenantTx(ctx, scope.TenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id, tenant_id, finding_id, ingest_run_id, scan_source_id, asset_id, track,
			       occurrence_key, scanner_family, scanner_name, coalesce(scanner_version, ''),
			       coalesce(tool_record_id, ''), location, tool_severity, normalized, raw,
			       present, seen_count, first_seen, last_seen
			FROM occurrence
			WHERE tenant_id = $1 AND scan_source_id = $2 AND scanner_family = $3
			  AND asset_id = $4 AND track = $5 AND present = true`

		rows, err := tx.Query(ctx, query, scope.TenantID, scope.ScanSourceID, scope.ScannerFamily, scope.AssetID, scope.Track)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var (
				occ          domain.Occurrence
				locationJSON []byte
			)
			err := rows.Scan(
				&occ.ID, &occ.TenantID, &occ.FindingID, &occ.IngestRunID, &occ.ScanSourceID, &occ.AssetID, &occ.Track,
				&occ.OccurrenceKey, &occ.ScannerFamily, &occ.ScannerName, &occ.ScannerVersion,
				&occ.ToolRecordID, &locationJSON, &occ.ToolSeverity, &occ.Normalized, &occ.Raw,
				&occ.Present, &occ.SeenCount, &occ.FirstSeen, &occ.LastSeen,
			)
			if err != nil {
				return err
			}
			if len(locationJSON) > 0 {
				_ = json.Unmarshal(locationJSON, &occ.Location)
			}
			occurrences = append(occurrences, &occ)
		}
		return rows.Err()
	})

	return occurrences, err
}

// UpdateOccurrencesPresence toggles the present boolean on specified occurrences (D13).
func (s *PostgresStore) UpdateOccurrencesPresence(ctx context.Context, tenantID uuid.UUID, occurrenceIDs []uuid.UUID, present bool) error {
	if len(occurrenceIDs) == 0 {
		return nil
	}

	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `UPDATE occurrence SET present = $1 WHERE tenant_id = $2 AND id = ANY($3)`
		_, err := tx.Exec(ctx, query, present, tenantID, occurrenceIDs)
		return err
	})
}

// GetActiveScopeFindings retrieves findings in active states for an asset and track (D13).
func (s *PostgresStore) GetActiveScopeFindings(ctx context.Context, tenantID, assetID uuid.UUID, track string) ([]*domain.Finding, error) {
	var findings []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding
			WHERE tenant_id = $1 AND asset_id = $2 AND track = $3
			  AND state IN ('open', 'under_investigation', 'affected') FOR UPDATE`, tenantID, assetID, track)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			findings = append(findings, f)
		}
		return rows.Err()
	})
	return findings, err
}

// TrackHasFindings says whether the asset ever had a finding on the track, whatever its state now (D225).
func (s *PostgresStore) TrackHasFindings(ctx context.Context, tenantID, assetID uuid.UUID, track string) (bool, error) {
	var has bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM finding WHERE tenant_id = $1 AND asset_id = $2 AND track = $3)`,
			tenantID, assetID, track).Scan(&has)
	})
	return has, err
}

// CountPresentOccurrences counts the number of present occurrences for a finding (D12).
func (s *PostgresStore) CountPresentOccurrences(ctx context.Context, tenantID, findingID uuid.UUID) (int, error) {
	var count int
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `SELECT COUNT(*) FROM occurrence WHERE tenant_id = $1 AND finding_id = $2 AND present = true`
		return tx.QueryRow(ctx, query, tenantID, findingID).Scan(&count)
	})
	return count, err
}

// CountPresentOccurrencesBatch counts present occurrences for many findings in one query.
// Findings with none are absent from the map (count 0).
func (s *PostgresStore) CountPresentOccurrencesBatch(ctx context.Context, tenantID uuid.UUID, findingIDs []uuid.UUID) (map[uuid.UUID]int, error) {
	out := make(map[uuid.UUID]int, len(findingIDs))
	if len(findingIDs) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT finding_id, count(*) FROM occurrence
			WHERE tenant_id = $1 AND finding_id = ANY($2) AND present GROUP BY finding_id`, tenantID, findingIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			out[id] = n
		}
		return rows.Err()
	})
	return out, err
}

// CheckScopeOrdering checks whether the incoming scanFinished timestamp is older than the last applied scan (D13 line 204).
func (s *PostgresStore) CheckScopeOrdering(scope CloseScope, scanFinished time.Time) (bool, error) {
	return s.CheckScopeOrderingContext(context.Background(), scope, scanFinished)
}

// CheckScopeOrderingContext propagates ctx so canceled ingest jobs release tenant transactions and scope locks (02-091).
func (s *PostgresStore) CheckScopeOrderingContext(ctx context.Context, scope CloseScope, scanFinished time.Time) (bool, error) {
	if scanFinished.IsZero() {
		return false, nil
	}

	query := `
		SELECT MAX(r.scan_finished)
		FROM ingest_run r
		JOIN ingest_run_scope s ON s.ingest_run_id = r.id AND s.tenant_id = r.tenant_id
		WHERE s.tenant_id = $1 AND s.scan_source_id = $2 AND s.scanner_family = $3
		  AND s.asset_id = $4 AND s.track = $5 AND r.status IN ('completed', 'completed_with_errors')`

	// ingest_run and ingest_run_scope are under FORCE RLS: without the tenant
	// context the query silently sees zero rows and no run is ever stale.
	var latest *time.Time
	err := s.withTenantTx(ctx, scope.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query,
			scope.TenantID, scope.ScanSourceID, scope.ScannerFamily, scope.AssetID, scope.Track).Scan(&latest)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	if latest != nil && scanFinished.Before(*latest) {
		return true, nil
	}
	return false, nil
}

// RecordFindingEvents persists audit trail events into the partitioned finding_event table (D12, D25).
func (s *PostgresStore) RecordFindingEvents(ctx context.Context, tenantID uuid.UUID, events []*domain.FindingEvent) error {
	if len(events) == 0 {
		return nil
	}

	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO finding_event (id, tenant_id, finding_id, at, actor, type, "from", "to", note)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`

		batch := &pgx.Batch{}
		for _, ev := range events {
			id := ev.ID
			if id == domain.NilID {
				id = domain.NewID()
			}
			at := ev.At
			if at.IsZero() {
				at = time.Now().UTC()
			}
			batch.Queue(query, id, tenantID, ev.FindingID, at, ev.Actor, ev.Type, ev.From, ev.To, ev.Note)
		}
		return sendBatch(ctx, tx, batch, "record finding events")
	})
}

// GetFindingEvents retrieves the chronological event timeline for a finding (D12, D18).
func (s *PostgresStore) GetFindingEvents(ctx context.Context, tenantID, findingID uuid.UUID) ([]*domain.FindingEvent, error) {
	var events []*domain.FindingEvent

	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id, finding_id, at, actor, type, "from", "to", coalesce(note, '')
			FROM finding_event
			WHERE tenant_id = $1 AND finding_id = $2
			ORDER BY at ASC`

		rows, err := tx.Query(ctx, query, tenantID, findingID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var ev domain.FindingEvent
			if err := rows.Scan(&ev.ID, &ev.FindingID, &ev.At, &ev.Actor, &ev.Type, &ev.From, &ev.To, &ev.Note); err != nil {
				return err
			}
			events = append(events, &ev)
		}
		return rows.Err()
	})

	return events, err
}

// ListFindings retrieves all findings for a tenant (used by Query API D14).
func (s *PostgresStore) ListFindings(ctx context.Context, tenantID uuid.UUID) ([]*domain.Finding, error) {
	var findings []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding WHERE tenant_id = $1
			ORDER BY risk_score DESC, last_seen DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			findings = append(findings, f)
		}
		return rows.Err()
	})
	return findings, err
}

// CanonicalVulnIDs resolves identifiers through the global alias table and the tenant's own aliases (D19).
func (s *PostgresStore) CanonicalVulnIDs(ctx context.Context, tenantID uuid.UUID, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT alias, vulnerability_id FROM vulnerability_alias WHERE alias = ANY($1)
			UNION ALL
			SELECT alias, vulnerability_id FROM vulnerability_alias_local WHERE tenant_id = $2 AND alias = ANY($1)`, ids, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var alias, canon string
			if err := rows.Scan(&alias, &canon); err != nil {
				return err
			}
			if _, ok := out[alias]; !ok {
				out[alias] = canon
			}
		}
		return rows.Err()
	})
	return out, err
}

// ListCorrelated returns the other findings that share a finding's correlation key.
func (s *PostgresStore) ListCorrelated(ctx context.Context, tenantID, findingID uuid.UUID) ([]*domain.Finding, error) {
	var out []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding
			WHERE tenant_id = $1 AND id <> $2 AND correlation_key IS NOT NULL
			  AND correlation_key = (SELECT correlation_key FROM finding WHERE tenant_id = $1 AND id = $2)
			ORDER BY risk_score DESC, id LIMIT 50`, tenantID, findingID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// QueryFindings runs the filter grammar as SQL with keyset pagination (D16). It returns up to limit+1
// rows so the caller can tell whether another page exists. The tenant filter is also enforced by RLS.
func (s *PostgresStore) QueryFindings(ctx context.Context, tenantID uuid.UUID, q *grammar.Query, sortKey string, limit int, cur *sqlbuilder.Cursor) ([]*domain.Finding, error) {
	var out []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q, err := applicationsByID(ctx, tx, tenantID, q)
		if err != nil {
			return err
		}
		sqlStr, args, err := sqlbuilder.BuildFindingQuery(tenantID, findingCols, q, sortKey, limit, cur)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, sqlStr, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// CountFindings counts the findings a query matches, up to one more than sqlbuilder.CountLimit.
func (s *PostgresStore) CountFindings(ctx context.Context, tenantID uuid.UUID, q *grammar.Query) (int, error) {
	var n int
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q, err := applicationsByID(ctx, tx, tenantID, q)
		if err != nil {
			return err
		}
		sqlStr, args := sqlbuilder.BuildCountQuery(tenantID, q)
		return tx.QueryRow(ctx, sqlStr, args...).Scan(&n)
	})
	return n, err
}

// applicationsByID gives the query with the applications that it names by slug or name replaced by their ids. A name inside the
// query of findings hides from the planner which application is asked for: it takes them all for average, and for a small one it
// would read the whole list in order to fill a page (D219).
func applicationsByID(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, q *grammar.Query) (*grammar.Query, error) {
	if q == nil {
		return nil, nil
	}
	out := &grammar.Query{Terms: slices.Clone(q.Terms)}
	for i, term := range out.Terms {
		if term.Text != "" || !strings.EqualFold(term.Field, "app") {
			continue
		}
		var values []grammar.Value
		for _, v := range term.Values {
			if _, err := uuid.Parse(v.Raw); err == nil {
				values = append(values, v)
				continue
			}
			rows, err := tx.Query(ctx, `SELECT id FROM application WHERE tenant_id = $1 AND (slug = $2 OR name ILIKE $3)`, tenantID, v.Raw, escapeLike(v.Raw))
			if err != nil {
				return nil, err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			if err != nil {
				return nil, err
			}
			for _, id := range ids {
				values = append(values, grammar.Value{Raw: id.String()})
			}
		}
		if len(values) == 0 {
			values = []grammar.Value{{Raw: uuid.Nil.String()}} // no such application: it has no findings, and with - it excludes none
		}
		out.Terms[i].Values = values
	}
	return out, nil
}

// GetFinding retrieves a finding and its active occurrences (D14).
func (s *PostgresStore) GetFinding(ctx context.Context, tenantID, findingID uuid.UUID) (*domain.Finding, []*domain.Occurrence, error) {
	var (
		f           *domain.Finding
		occurrences []*domain.Occurrence
	)

	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		f, err = scanFinding(tx.QueryRow(ctx, `SELECT `+findingCols+` FROM finding WHERE tenant_id = $1 AND id = $2`, tenantID, findingID))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Fetch occurrences
		occQuery := `
			SELECT id, tenant_id, finding_id, ingest_run_id, scan_source_id, asset_id, track,
			       occurrence_key, scanner_family, scanner_name, coalesce(scanner_version, ''),
			       coalesce(tool_record_id, ''), location, tool_severity, normalized, raw,
			       present, seen_count, first_seen, last_seen
			FROM occurrence
			WHERE tenant_id = $1 AND finding_id = $2
			ORDER BY present DESC, last_seen DESC`

		rows, err := tx.Query(ctx, occQuery, tenantID, findingID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var (
				occ        domain.Occurrence
				occLocJSON []byte
			)
			if err := rows.Scan(
				&occ.ID, &occ.TenantID, &occ.FindingID, &occ.IngestRunID, &occ.ScanSourceID, &occ.AssetID, &occ.Track,
				&occ.OccurrenceKey, &occ.ScannerFamily, &occ.ScannerName, &occ.ScannerVersion,
				&occ.ToolRecordID, &occLocJSON, &occ.ToolSeverity, &occ.Normalized, &occ.Raw,
				&occ.Present, &occ.SeenCount, &occ.FirstSeen, &occ.LastSeen,
			); err != nil {
				return err
			}
			if len(occLocJSON) > 0 {
				_ = json.Unmarshal(occLocJSON, &occ.Location)
			}
			occurrences = append(occurrences, &occ)
		}
		return rows.Err()
	})

	if err != nil {
		return nil, nil, err
	}
	return f, occurrences, nil
}

// LookupAsset queries an asset by natural key (tenant_id, type, key) (D10).
func (s *PostgresStore) LookupAsset(ctx context.Context, tenantID uuid.UUID, assetType domain.AssetType, key string) (*domain.Asset, error) {
	var a domain.Asset
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id, tenant_id, application_id, service_id, environment_id, type, key, display_name, active, first_seen, last_seen
			FROM asset
			WHERE tenant_id = $1 AND type = $2 AND key = $3`

		var typeStr string
		err := tx.QueryRow(ctx, query, tenantID, string(assetType), key).Scan(
			&a.ID, &a.TenantID, &a.ApplicationID, &a.ServiceID, &a.EnvironmentID,
			&typeStr, &a.Key, &a.DisplayName, &a.Active, &a.FirstSeen, &a.LastSeen,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		a.Type = domain.AssetType(typeStr)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CreateAsset persists a new asset record (D10).
func (s *PostgresStore) CreateAsset(ctx context.Context, asset *domain.Asset) error {
	return s.withTenantTx(ctx, asset.TenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO asset (id, tenant_id, application_id, service_id, environment_id, type, key, display_name, active, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (tenant_id, type, key) DO UPDATE SET
				last_seen = EXCLUDED.last_seen,
				display_name = COALESCE(NULLIF(EXCLUDED.display_name, ''), asset.display_name)`

		now := time.Now().UTC()
		firstSeen := asset.FirstSeen
		if firstSeen.IsZero() {
			firstSeen = now
		}
		lastSeen := asset.LastSeen
		if lastSeen.IsZero() {
			lastSeen = now
		}

		_, err := tx.Exec(ctx, query,
			asset.ID, asset.TenantID, asset.ApplicationID, asset.ServiceID, asset.EnvironmentID,
			string(asset.Type), asset.Key, asset.DisplayName, asset.Active, firstSeen, lastSeen,
		)
		return err
	})
}

// LookupApplication queries an application by slug within a tenant (D10).
func (s *PostgresStore) LookupApplication(ctx context.Context, tenantID uuid.UUID, slug string) (*domain.Application, error) {
	var app domain.Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT ` + applicationCols + `
			FROM application
			WHERE tenant_id = $1 AND slug = $2`

		err := scanApplication(tx.QueryRow(ctx, query, tenantID, slug), &app)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &app, nil
}

// applicationCols and scanApplication read every field the score and the SLA use (D40, D55).
const applicationCols = `id, tenant_id, slug, name, coalesce(description, ''), business_criticality, internet_facing,
	data_classification, compensating_controls, owners, selectors, lifecycle, version, created_at, coalesce(hierarchy_path, ''),
	compliance_scope, managed_by, type, repository, branch, environment, attributes, release_tags, team, on_call, labels,
	provenance_signers, hostname`

func scanApplication(row pgx.Row, app *domain.Application) error {
	var owners, selectors, attrs, labels []byte
	var hPath string
	if err := row.Scan(&app.ID, &app.TenantID, &app.Slug, &app.Name, &app.Description, &app.BusinessCriticality, &app.InternetFacing,
		&app.DataClassification, &app.CompensatingControls, &owners, &selectors, &app.Lifecycle, &app.Version, &app.CreatedAt, &hPath,
		&app.ComplianceScope, &app.ManagedBy, &app.Type, &app.Repository, &app.Branch, &app.Environment, &attrs, &app.ReleaseTags,
		&app.Team, &app.OnCall, &labels, &app.ProvenanceSigners, &app.Hostname); err != nil {
		return err
	}
	app.HierarchyPath = hPath
	if len(labels) > 2 {
		_ = json.Unmarshal(labels, &app.Labels)
	}
	if len(owners) > 0 {
		_ = json.Unmarshal(owners, &app.Owners)
	}
	if len(selectors) > 0 {
		_ = json.Unmarshal(selectors, &app.Selectors)
	}
	if len(attrs) > 0 {
		_ = json.Unmarshal(attrs, &app.Attributes)
	}
	return nil
}

// labelsJSON is an application's labels as stored: an object, {} when there are none (the column is NOT NULL).
func labelsJSON(l map[string]string) []byte {
	if len(l) == 0 {
		return []byte("{}")
	}
	b, _ := json.Marshal(l)
	return b
}

// ErrApplicationExists is returned by CreateApplication when the slug is taken, usually by a concurrent ingest.
var ErrApplicationExists = errors.New("store: an application with this slug exists")

// CreateApplication creates an application for ingest (D10): the Unassigned application, or one named by the
// upload context. It never changes an existing row, so a scan cannot overwrite what a resource or a person set
// (D55); on a taken slug it returns ErrApplicationExists and the caller reads the existing row. The row is
// unmanaged ('none'), so a resource of the same name can adopt it (D49).
func (s *PostgresStore) CreateApplication(ctx context.Context, app *domain.Application) error {
	return s.withTenantTx(ctx, app.TenantID, func(tx pgx.Tx) error {
		createdAt := app.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		attrsJSON, _ := json.Marshal(app.Attributes)
		if app.Attributes == nil {
			attrsJSON = []byte("{}")
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO application (id, tenant_id, slug, name, description, business_criticality, internet_facing,
			                         data_classification, compensating_controls, lifecycle, version, created_at, managed_by,
			                         hierarchy_path, attributes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, $11, 'none', $12, $13)
			ON CONFLICT (tenant_id, slug) DO NOTHING`,
			app.ID, app.TenantID, app.Slug, app.Name, app.Description, app.BusinessCriticality, app.InternetFacing,
			nonNil(app.DataClassification), nonNil(app.CompensatingControls), app.Lifecycle, createdAt, nonEmpty(app.HierarchyPath), attrsJSON)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrApplicationExists
		}
		return err
	})
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// CreateIngestRun records an ingestion run (D2).
func (s *PostgresStore) CreateIngestRun(ctx context.Context, run *domain.IngestRun) error {
	return s.withTenantTx(ctx, run.TenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO ingest_run (
				id, tenant_id, upload_id, scan_source_id, application_id, asset_id, track,
				scanner_family, scanner_version, format, status, scan_started, scan_finished, stats, created_at, context
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`

		statsJSON, _ := json.Marshal(run.Stats)
		ctxJSON, _ := json.Marshal(run.Context)
		createdAt := run.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}

		var scanSourceID *uuid.UUID
		if run.ScanSourceID != uuid.Nil {
			scanSourceID = &run.ScanSourceID
		}
		var scanStarted *time.Time
		if !run.ScanStarted.IsZero() {
			scanStarted = &run.ScanStarted
		}
		var scanFinished *time.Time
		if !run.ScanFinished.IsZero() {
			scanFinished = &run.ScanFinished
		}

		_, err := tx.Exec(ctx, query,
			run.ID, run.TenantID, run.UploadID, scanSourceID, run.ApplicationID, run.AssetID, run.Track,
			run.ScannerFamily, run.ScannerVersion, run.Format, string(run.Status),
			scanStarted, scanFinished, statsJSON, createdAt, ctxJSON,
		)
		return err
	})
}

// GetIngestRun fetches an ingest run by id (D2).
func (s *PostgresStore) GetIngestRun(ctx context.Context, tenantID, runID uuid.UUID) (*domain.IngestRun, error) {
	var run domain.IngestRun
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id, tenant_id, upload_id, scan_source_id, application_id, asset_id, track,
			       scanner_family, coalesce(scanner_version, ''), format, status,
			       scan_started, scan_finished, stats, coalesce(error, ''), created_at, finished_at, context,
			       holds_secrets, report_purged_at
			FROM ingest_run
			WHERE tenant_id = $1 AND id = $2`

		var (
			statsJSON    []byte
			ctxJSON      []byte
			statusStr    string
			scanSourceID *uuid.UUID
			scanStarted  *time.Time
			scanFinished *time.Time
			finishedAt   *time.Time
		)
		err := tx.QueryRow(ctx, query, tenantID, runID).Scan(
			&run.ID, &run.TenantID, &run.UploadID, &scanSourceID, &run.ApplicationID, &run.AssetID, &run.Track,
			&run.ScannerFamily, &run.ScannerVersion, &run.Format, &statusStr,
			&scanStarted, &scanFinished, &statsJSON, &run.Error, &run.CreatedAt, &finishedAt, &ctxJSON,
			&run.HoldsSecrets, &run.ReportPurgedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if len(ctxJSON) > 0 {
			_ = json.Unmarshal(ctxJSON, &run.Context)
		}
		if scanSourceID != nil {
			run.ScanSourceID = *scanSourceID
		}
		if scanStarted != nil {
			run.ScanStarted = *scanStarted
		}
		if scanFinished != nil {
			run.ScanFinished = *scanFinished
		}
		run.FinishedAt = finishedAt
		run.Status = domain.IngestRunStatus(statusStr)
		if len(statsJSON) > 0 {
			_ = json.Unmarshal(statsJSON, &run.Stats)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// UpdateIngestRun updates an ingest run status and statistics (D2).
func (s *PostgresStore) UpdateIngestRun(ctx context.Context, run *domain.IngestRun) error {
	return s.withTenantTx(ctx, run.TenantID, func(tx pgx.Tx) error {
		query := `
			UPDATE ingest_run
			SET status = $1, stats = $2, finished_at = $3, error = $4, holds_secrets = holds_secrets OR $7,
			    scanner_version = coalesce(nullif($8, ''), scanner_version)
			WHERE tenant_id = $5 AND id = $6`

		statsJSON, _ := json.Marshal(run.Stats)
		_, err := tx.Exec(ctx, query, string(run.Status), statsJSON, run.FinishedAt, run.Error, run.TenantID, run.ID, run.HoldsSecrets, run.ScannerVersion)
		return err
	})
}

// RecordRunScope links an asset/track scope to an ingest run (D10, D13).
func (s *PostgresStore) RecordRunScope(ctx context.Context, scope *domain.IngestRunScope) error {
	return s.withTenantTx(ctx, scope.TenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO ingest_run_scope (ingest_run_id, tenant_id, scan_source_id, scanner_family, asset_id, track)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (ingest_run_id, asset_id, track, scanner_family) DO NOTHING`

		_, err := tx.Exec(ctx, query, scope.IngestRunID, scope.TenantID, scope.ScanSourceID, scope.ScannerFamily, scope.AssetID, scope.Track)
		return err
	})
}

// RecordRunResult records ephemeral scan run findings without polluting main inventory (D10).
func (s *PostgresStore) RecordRunResult(ctx context.Context, result *domain.IngestRunResult) error {
	return s.withTenantTx(ctx, result.TenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO ingest_run_result (id, tenant_id, ingest_run_id, finding_key, is_new, is_fixed, severity, category, location, raw_payload, created_at, title)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`

		locJSON, _ := json.Marshal(result.Location)
		createdAt := result.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}

		_, err := tx.Exec(ctx, query,
			domain.NewID(), result.TenantID, result.IngestRunID, result.FindingKey, result.IsNew, result.IsFixed,
			string(result.Severity), string(result.Category), locJSON, result.RawPayload, createdAt, result.Title,
		)
		return err
	})
}

// SaveSBOM saves an SBOM and its components (docs/12).
func (s *PostgresStore) SaveSBOM(ctx context.Context, sbom *domain.SBOM, components []domain.SBOMComponent) error {
	return s.withTenantTx(ctx, sbom.TenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO sbom (id, tenant_id, asset_id, ingest_run_id, format, spec_version, serial, object_ref, root_component, component_count, dependencies, created_at, track)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, COALESCE(NULLIF($13, ''), 'default'))`

		depsJSON, _ := json.Marshal(sbom.Dependencies)
		createdAt := sbom.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}

		_, err := tx.Exec(ctx, query,
			sbom.ID, sbom.TenantID, sbom.AssetID, sbom.IngestRunID, sbom.Format, sbom.SpecVersion,
			sbom.Serial, sbom.ObjectRef, sbom.RootComponent, sbom.ComponentCount, depsJSON, createdAt, sbom.Track,
		)
		if err != nil {
			return err
		}

		compQuery := `
			INSERT INTO sbom_component (tenant_id, sbom_id, ref, purl, purl_base, name, version, licenses, scope, direct, hashes,
			                            license_expression, license_ids, cpe, supplier, authors, publisher, copyright, component_type, external_refs)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
			ON CONFLICT (tenant_id, sbom_id, ref) DO UPDATE SET
				purl = EXCLUDED.purl,
				version = EXCLUDED.version`

		for _, c := range components {
			hashesJSON, _ := json.Marshal(c.Hashes)
			if len(hashesJSON) == 0 || string(hashesJSON) == "null" {
				hashesJSON = []byte("{}")
			}
			licenses := c.Licenses
			if licenses == nil {
				licenses = []string{}
			}
			compTenantID := c.TenantID
			if compTenantID == domain.NilID {
				compTenantID = sbom.TenantID
			}
			// D158: the raw strings stay as the reader gave them; the SPDX reading of them is stored beside.
			lic := license.Normalize(licenses)
			ids := lic.IDs
			if ids == nil {
				ids = []string{}
			}
			_, err := tx.Exec(ctx, compQuery,
				compTenantID, sbom.ID, c.Ref, c.Purl, c.PurlBase, c.Name, c.Version, licenses, c.Scope, c.Direct, hashesJSON,
				nonEmpty(lic.Expression), ids,
				nullText(c.CPE), nullText(c.Supplier), nullTextArray(c.Authors), nullText(c.Publisher), nullText(c.Copyright),
				nullText(c.Type), externalRefsJSON(c.ExternalRefs),
			)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// GetSBOM retrieves the SBOM of an asset and its components (docs/12). An asset has one per track: the primary
// track's comes first (main, then default), else the newest, so the answer does not depend on which branch ran last.
func (s *PostgresStore) GetSBOM(ctx context.Context, tenantID, assetID uuid.UUID) (*domain.SBOM, []domain.SBOMComponent, error) {
	var (
		sbom       domain.SBOM
		components []domain.SBOMComponent
	)

	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT id, tenant_id, asset_id, ingest_run_id, format, spec_version, serial, coalesce(object_ref, ''),
			       coalesce(root_component, ''), component_count, dependencies, created_at, track
			FROM sbom
			WHERE tenant_id = $1 AND asset_id = $2
			ORDER BY CASE track WHEN 'main' THEN 0 WHEN 'default' THEN 1 ELSE 2 END, created_at DESC
			LIMIT 1`

		var depsJSON []byte
		err := tx.QueryRow(ctx, query, tenantID, assetID).Scan(
			&sbom.ID, &sbom.TenantID, &sbom.AssetID, &sbom.IngestRunID, &sbom.Format, &sbom.SpecVersion,
			&sbom.Serial, &sbom.ObjectRef, &sbom.RootComponent, &sbom.ComponentCount, &depsJSON, &sbom.CreatedAt, &sbom.Track,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if len(depsJSON) > 0 {
			_ = json.Unmarshal(depsJSON, &sbom.Dependencies)
		}

		compQuery := `
			SELECT ` + componentCols + `
			FROM sbom_component
			WHERE tenant_id = $1 AND sbom_id = $2`

		rows, err := tx.Query(ctx, compQuery, tenantID, sbom.ID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			c, err := scanComponent(rows)
			if err != nil {
				return err
			}
			c.TenantID = tenantID
			c.SBOMID = sbom.ID
			components = append(components, c)
		}
		return rows.Err()
	})

	if err != nil {
		return nil, nil, err
	}
	return &sbom, components, nil
}

// tokenUseMark is how old the time of the last use of a token gets before it is written again: a busy pipeline does not write on every request.
const tokenUseMark = 5 * time.Minute

// LookupTokenByHash retrieves an API token record by its SHA-256 hash (D8).
// It runs under the tenant's RLS context, so a token of another tenant is invisible.
func (s *PostgresStore) LookupTokenByHash(ctx context.Context, tenantID uuid.UUID, tokenHash string) (*auth.TokenRecord, error) {
	var rec auth.TokenRecord
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var (
			name, roleStr string
			expiresAt     *time.Time
			scanSourceID  *uuid.UUID
			rateLimit     *int
			quota         *int64
			userID        *uuid.UUID
			held          string
			unmarked      bool
		)
		// A person's token ends with their membership and with the person, as a session does (D268).
		err := tx.QueryRow(ctx, `
			SELECT t.id, t.tenant_id, t.name, encode(t.hash, 'hex'), t.role, t.scopes, t.expires_at, t.created_at, t.scan_source_id, t.rate_limit, t.quota,
			       t.user_id, coalesce(m.role, ''), coalesce(t.last_used_at < now() - make_interval(secs => $3), TRUE) AND coalesce(t.expires_at > now(), TRUE)
			FROM api_token t
			LEFT JOIN app_user u ON u.id = t.user_id AND u.status = 'active'
			LEFT JOIN tenant_member m ON m.tenant_id = t.tenant_id AND m.user_id = u.id
			WHERE t.tenant_id = $1 AND t.hash = decode($2, 'hex') AND t.revoked_at IS NULL AND (t.user_id IS NULL OR m.user_id IS NOT NULL)`,
			tenantID, tokenHash, tokenUseMark.Seconds()).Scan(
			&rec.ID, &rec.TenantID, &name, &rec.TokenHash, &roleStr, &rec.Scopes, &expiresAt, &rec.CreatedAt, &scanSourceID, &rateLimit, &quota,
			&userID, &held, &unmarked)
		if err != nil {
			return err
		}
		if unmarked {
			if _, err := tx.Exec(ctx, `UPDATE api_token SET last_used_at = now() WHERE tenant_id = $1 AND id = $2`, tenantID, rec.ID); err != nil {
				return err
			}
		}
		rec.Subject = name
		rec.Role = auth.Role(roleStr)
		if userID != nil {
			rec.UserID = *userID
			rec.Role = auth.LowerRole(rec.Role, auth.Role(held))
		}
		rec.ScanSourceID = scanSourceID
		rec.RateLimit = rateLimit
		rec.Quota = quota
		if expiresAt != nil {
			rec.ExpiresAt = *expiresAt
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, auth.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// SaveToken persists or updates an API token record (D8).
func (s *PostgresStore) SaveToken(ctx context.Context, record *auth.TokenRecord) error {
	query := `
		INSERT INTO api_token (id, tenant_id, name, prefix, hash, role, scopes, expires_at, created_at, scan_source_id, rate_limit, quota, user_id)
		VALUES ($1, $2, $3, $4, decode($5, 'hex'), $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (id) DO UPDATE SET
			role = EXCLUDED.role,
			scopes = EXCLUDED.scopes,
			expires_at = EXCLUDED.expires_at,
			scan_source_id = EXCLUDED.scan_source_id,
			rate_limit = EXCLUDED.rate_limit,
			quota = EXCLUDED.quota`

	var expiresAt *time.Time
	if !record.ExpiresAt.IsZero() {
		expiresAt = &record.ExpiresAt
	}
	createdAt := record.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	prefix := "rpt_"
	if len(record.TokenHash) >= 8 {
		prefix = record.TokenHash[:8]
	}
	scopes := record.Scopes
	if scopes == nil {
		scopes = []string{}
	}

	return s.withTenantTx(ctx, record.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, query,
			record.ID, record.TenantID, record.Subject, prefix, record.TokenHash, string(record.Role),
			scopes, expiresAt, createdAt, record.ScanSourceID, record.RateLimit, record.Quota, nullUUID(record.UserID),
		)
		return err
	})
}

// CreateTenant inserts a new tenant into the global tenant table (D4, D8).
func (s *PostgresStore) CreateTenant(ctx context.Context, tenant *domain.Tenant) error {
	query := `
		INSERT INTO tenant (id, slug, display_name, k8s_namespace, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (slug) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			k8s_namespace = EXCLUDED.k8s_namespace`

	createdAt := tenant.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	_, err := s.pool.Exec(ctx, query, tenant.ID, tenant.Slug, tenant.DisplayName, tenant.K8sNamespace, createdAt)
	return err
}

// GetTenant fetches a tenant by UUID (D4, D8).
func (s *PostgresStore) GetTenant(ctx context.Context, tenantID uuid.UUID) (*domain.Tenant, error) {
	query := `SELECT id, slug, display_name, coalesce(k8s_namespace, ''), created_at FROM tenant WHERE id = $1`
	var t domain.Tenant
	err := s.pool.QueryRow(ctx, query, tenantID).Scan(&t.ID, &t.Slug, &t.DisplayName, &t.K8sNamespace, &t.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &t, nil
}

// SaveTenant implements apply.ConfigStore.
func (s *PostgresStore) SaveTenant(ctx context.Context, tenant domain.Tenant) error {
	return s.CreateTenant(ctx, &tenant)
}

// GetTenantBySlug implements apply.ConfigStore.
func (s *PostgresStore) GetTenantBySlug(ctx context.Context, slug string) (*domain.Tenant, error) {
	query := `SELECT id, slug, display_name, coalesce(k8s_namespace, ''), created_at FROM tenant WHERE slug = $1`
	var t domain.Tenant
	err := s.pool.QueryRow(ctx, query, slug).Scan(&t.ID, &t.Slug, &t.DisplayName, &t.K8sNamespace, &t.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &t, nil
}

// ClaimNamespace binds a namespace to a tenant (D20). A namespace has one owner.
// Written by rampart_system only (the operator path).
func (s *PostgresStore) ClaimNamespace(ctx context.Context, tenantID uuid.UUID, namespace string) error {
	var owner uuid.UUID
	err := s.pool.QueryRow(ctx, `
		INSERT INTO tenant_namespace (namespace, tenant_id) VALUES ($1, $2)
		ON CONFLICT (namespace) DO UPDATE SET namespace = EXCLUDED.namespace
		RETURNING tenant_id`, namespace, tenantID).Scan(&owner)
	if err != nil {
		return err
	}
	if owner != tenantID {
		return apply.ErrNamespaceOwned
	}
	return nil
}

// SyncTenantNamespaces atomically sets the namespaces owned by tenantID to exactly namespaces (D20, H22).
// If any requested namespace is owned by another tenant, ErrNamespaceOwned is returned and nothing changes.
func (s *PostgresStore) SyncTenantNamespaces(ctx context.Context, tenantID uuid.UUID, namespaces []string) error {
	return s.withSystemTx(ctx, func(tx pgx.Tx) error {
		keep := make([]string, 0, len(namespaces))
		for _, ns := range namespaces {
			var owner uuid.UUID
			err := tx.QueryRow(ctx, `
				INSERT INTO tenant_namespace (namespace, tenant_id) VALUES ($1, $2)
				ON CONFLICT (namespace) DO UPDATE SET namespace = EXCLUDED.namespace
				RETURNING tenant_id`, ns, tenantID).Scan(&owner)
			if err != nil {
				return err
			}
			if owner != tenantID {
				return apply.ErrNamespaceOwned
			}
			keep = append(keep, ns)
		}
		_, err := tx.Exec(ctx, `DELETE FROM tenant_namespace WHERE tenant_id = $1 AND NOT (namespace = ANY($2::text[]))`, tenantID, keep)
		return err
	})
}

// GetTenantByNamespace returns the tenant that lists the namespace in spec.namespaces (D20).
func (s *PostgresStore) GetTenantByNamespace(ctx context.Context, namespace string) (*domain.Tenant, error) {
	var t domain.Tenant
	err := s.pool.QueryRow(ctx, `
		SELECT t.id, t.slug, t.display_name, coalesce(t.k8s_namespace, ''), t.created_at
		FROM tenant_namespace n JOIN tenant t ON t.id = n.tenant_id WHERE n.namespace = $1`, namespace).
		Scan(&t.ID, &t.Slug, &t.DisplayName, &t.K8sNamespace, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// SaveApplication implements apply.ConfigStore: the Application resource is the truth for the row it manages.
// Who owns the row decides what a resource may do to it (docs/16 D21, D49): a new row is made by the resource; an
// unmanaged one ('none', made by ingest or let go by a resource) is adopted; one made in the UI is not touched.
// When the context the score uses changed (criticality, exposure, data classification, compensating controls),
// the tenant is flagged and the SLA sweep re-scores its findings (D40, D55).
func (s *PostgresStore) SaveApplication(ctx context.Context, app domain.Application) error {
	owners, _ := json.Marshal(nonNil(app.Owners))
	selectors, _ := json.Marshal(app.Selectors)
	attrsJSON, _ := json.Marshal(app.Attributes)
	if app.Attributes == nil {
		attrsJSON = []byte("{}")
	}
	saved := false
	var teamOf uuid.UUID // the application, when its team changed
	err := s.withTenantTx(ctx, app.TenantID, func(tx pgx.Tx) error {
		var prev domain.Application
		var managedBy string
		var existed bool
		var prevOwners, prevAttrs []byte
		err := tx.QueryRow(ctx, `SELECT managed_by, business_criticality, internet_facing, data_classification, compensating_controls, owners, attributes, id, team
			FROM application WHERE tenant_id = $1 AND slug = $2 FOR UPDATE`, app.TenantID, app.Slug).
			Scan(&managedBy, &prev.BusinessCriticality, &prev.InternetFacing, &prev.DataClassification, &prev.CompensatingControls, &prevOwners, &prevAttrs, &prev.ID, &prev.Team)
		switch {
		case err == nil:
			existed = true
			if len(prevAttrs) > 0 {
				_ = json.Unmarshal(prevAttrs, &prev.Attributes)
			}
		case errors.Is(err, pgx.ErrNoRows):
		default:
			return err
		}
		if existed && managedBy == "ui" {
			return nil
		}
		saved = true
		if existed && prev.Team != app.Team {
			teamOf = prev.ID
		}
		createdAt := app.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		hNodeID := app.HierarchyNodeID
		hPath := app.HierarchyPath
		if hPath != "" && hNodeID == nil {
			segs := strings.Split(hPath, ".")
			// Uses this same transaction (D62), not a second one opened on another pooled connection, so the
			// hierarchy node and the application row it's attached to commit or roll back together.
			node, err := ensureHierarchyPathTx(ctx, tx, app.TenantID, segs)
			if err != nil {
				return err
			}
			if node != nil {
				hNodeID = &node.ID
			}
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO application (id, tenant_id, slug, name, description, business_criticality, internet_facing,
			                         data_classification, compensating_controls, owners, selectors, lifecycle, version, created_at, managed_by,
			                         hierarchy_node_id, hierarchy_path, compliance_scope, type, repository, branch, environment, attributes,
			                         release_tags, team, on_call, labels, provenance_signers, hostname)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 1, $13, 'crd', $14, $15, $16, $17, $18, $19, $20, $21, $22,
			        $23, $24, $25, $26, $27)
			ON CONFLICT (tenant_id, slug) DO UPDATE SET
				name = EXCLUDED.name, description = EXCLUDED.description,
				business_criticality = EXCLUDED.business_criticality, internet_facing = EXCLUDED.internet_facing,
				data_classification = EXCLUDED.data_classification, compensating_controls = EXCLUDED.compensating_controls,
				owners = EXCLUDED.owners, selectors = EXCLUDED.selectors, lifecycle = EXCLUDED.lifecycle, managed_by = 'crd',
				compliance_scope = EXCLUDED.compliance_scope, type = EXCLUDED.type, repository = EXCLUDED.repository,
				branch = EXCLUDED.branch, environment = EXCLUDED.environment, attributes = EXCLUDED.attributes,
				release_tags = EXCLUDED.release_tags, team = EXCLUDED.team, on_call = EXCLUDED.on_call, labels = EXCLUDED.labels,
				provenance_signers = EXCLUDED.provenance_signers, hostname = EXCLUDED.hostname,
				hierarchy_node_id = COALESCE(EXCLUDED.hierarchy_node_id, application.hierarchy_node_id),
				hierarchy_path = COALESCE(EXCLUDED.hierarchy_path, application.hierarchy_path),
				version = application.version + 1`,
			app.ID, app.TenantID, app.Slug, app.Name, app.Description, app.BusinessCriticality, app.InternetFacing,
			nonNil(app.DataClassification), nonNil(app.CompensatingControls), owners, selectors, app.Lifecycle, createdAt,
			hNodeID, nonEmpty(hPath), nonNil(app.ComplianceScope), app.Type, app.Repository, app.Branch, app.Environment, attrsJSON,
			nonNil(app.ReleaseTags), app.Team, app.OnCall, labelsJSON(app.Labels), nonNil(app.ProvenanceSigners), app.Hostname); err != nil {
			return err
		}
		if hPath != "" {
			_, _ = tx.Exec(ctx, `UPDATE finding SET hierarchy_path = $1 WHERE tenant_id = $2 AND application_id = $3`, hPath, app.TenantID, app.ID)
		}
		if !existed || !scoreContextChanged(prev, app) {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE application SET rescore_needed = TRUE WHERE tenant_id = $1 AND slug = $2`, app.TenantID, app.Slug)
		return err
	})
	if err == nil && teamOf != uuid.Nil {
		// Its findings follow the new team (D264). A failure is repaired by the next scan, which does the same.
		_, err = s.ApplyApplicationCodeowners(ctx, app.TenantID, teamOf)
	}
	if err != nil || !saved || (app.Selectors.Empty() && app.Hostname == "") {
		return err
	}
	// Assets waiting in Unassigned that the selectors, or the host name (D207), now claim move here, with their findings (D56). It runs after
	// the save committed; it is repeatable, so a failure is repaired by the next reconcile.
	_, err = s.ReassignUnassignedAssets(ctx, app.TenantID)
	return err
}

// scoreContextChanged says whether a change to an application moves the score or the due date of its findings.
func scoreContextChanged(a, b domain.Application) bool {
	return domain.ScoreContextChanged(a, b)
}

// GetApplicationBySlug implements apply.ConfigStore.
func (s *PostgresStore) GetApplicationBySlug(ctx context.Context, tenantID uuid.UUID, slug string) (*domain.Application, error) {
	app, err := s.LookupApplication(ctx, tenantID, slug)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return app, nil
}

// FindApplicationByRef implements apply.ConfigStore. A reference that matches more than one application is refused with
// domain.ErrAmbiguousApplicationRef: under D140 one repository has an application per branch, and the first row PostgreSQL
// returned decided which one a source was bound to (docs/51 step 2.5).
func (s *PostgresStore) FindApplicationByRef(ctx context.Context, tenantID uuid.UUID, ref domain.ApplicationRef) (*domain.Application, error) {
	if strings.TrimSpace(ref.Name) != "" {
		app, err := s.GetApplicationBySlug(ctx, tenantID, ref.Name)
		if err == nil && app != nil {
			return app, nil
		}
	}
	if strings.TrimSpace(ref.Repository) != "" {
		// The suffix .git, not the characters of it: rtrim(repository, '.git') turned acme/rampart into acme/rampar.
		clean := strings.TrimSuffix(strings.TrimSpace(ref.Repository), ".git")
		app, err := s.findOneApplication(ctx, tenantID, `regexp_replace(lower(repository), '\.git$', '') = lower($2)`, clean)
		if err != nil || app != nil {
			return app, err
		}
	}
	if ref.Selector != nil && len(ref.Selector.MatchLabels) > 0 {
		// Each label matches a tag ("k=v" or "k:v") or an attribute of the Application resource, as the in-memory store does.
		// Before, only tags were read, and no field of the resource fills them, so a selector never matched (docs/51 step 2.5).
		keys := make([]string, 0, len(ref.Selector.MatchLabels))
		for k := range ref.Selector.MatchLabels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var conds []string
		args := []any{}
		for _, k := range keys {
			v := ref.Selector.MatchLabels[k]
			n := len(args) + 2
			conds = append(conds, fmt.Sprintf("(tags && ARRAY[$%d, $%d]::text[] OR attributes->>$%d = $%d)", n, n+1, n+2, n+3))
			args = append(args, k+"="+v, k+":"+v, k, v)
		}
		return s.findOneApplication(ctx, tenantID, strings.Join(conds, " AND "), args...)
	}
	return nil, nil
}

// findOneApplication returns the one application of the tenant that matches where (args are $2, $3, ...), nil when none does, and
// domain.ErrAmbiguousApplicationRef when several do.
func (s *PostgresStore) findOneApplication(ctx context.Context, tenantID uuid.UUID, where string, args ...any) (*domain.Application, error) {
	query := `
		SELECT id, tenant_id, hierarchy_node_id, coalesce(hierarchy_path, ''), slug, name,
		       coalesce(description, ''), business_criticality, internet_facing, data_classification,
		       compensating_controls, compliance_scope, selectors, lifecycle, type, repository, branch,
		       environment, owners, tags, version, created_at, release_tags, team, on_call, labels, provenance_signers, hostname
		FROM application
		WHERE tenant_id = $1 AND ` + where + `
		ORDER BY slug
		LIMIT 2`
	var found []domain.Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, append([]any{tenantID}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a domain.Application
			var rawSelectors, rawOwners, rawLabels []byte
			if err := rows.Scan(
				&a.ID, &a.TenantID, &a.HierarchyNodeID, &a.HierarchyPath, &a.Slug, &a.Name,
				&a.Description, &a.BusinessCriticality, &a.InternetFacing, &a.DataClassification,
				&a.CompensatingControls, &a.ComplianceScope, &rawSelectors, &a.Lifecycle, &a.Type, &a.Repository, &a.Branch,
				&a.Environment, &rawOwners, &a.Tags, &a.Version, &a.CreatedAt, &a.ReleaseTags, &a.Team, &a.OnCall, &rawLabels, &a.ProvenanceSigners, &a.Hostname,
			); err != nil {
				return err
			}
			if len(rawLabels) > 2 {
				_ = json.Unmarshal(rawLabels, &a.Labels)
			}
			if len(rawSelectors) > 0 {
				_ = json.Unmarshal(rawSelectors, &a.Selectors)
			}
			if len(rawOwners) > 0 {
				_ = json.Unmarshal(rawOwners, &a.Owners)
			}
			found = append(found, a)
		}
		return rows.Err()
	})
	switch {
	case err != nil:
		return nil, err
	case len(found) == 0:
		return nil, nil
	case len(found) > 1:
		return nil, fmt.Errorf("%w: %s and %s both match; name the application", domain.ErrAmbiguousApplicationRef, found[0].Slug, found[1].Slug)
	}
	return &found[0], nil
}

// SaveScanSourceRecord saves a full ScanSource domain object with application binding and categories.
func (s *PostgresStore) SaveScanSourceRecord(ctx context.Context, src *domain.ScanSource) (uuid.UUID, error) {
	if src == nil {
		return uuid.Nil, errors.New("scansource cannot be nil")
	}
	var id uuid.UUID
	err := s.withTenantTx(ctx, src.TenantID, func(tx pgx.Tx) error {
		policyJSON, _ := json.Marshal(src.IngestionPolicy)
		if src.IngestionPolicy == nil {
			policyJSON = []byte("{}")
		}
		claimsJSON := []byte("{}")
		hasToken := src.Auth.TokenSecretRef != nil
		feds := src.Auth.AllFederations()
		hasFed := len(feds) > 0
		authType := "token"
		if hasToken && hasFed {
			authType = "multi"
		} else if hasFed {
			authType = "federation"
		}

		if len(feds) > 0 && len(feds[0].BoundClaims) > 0 {
			claimsJSON, _ = json.Marshal(feds[0].BoundClaims)
		}
		cats := src.Categories
		if len(cats) == 0 {
			cats = []string{"all"}
		}
		scanType := src.Type
		if scanType == "" {
			scanType = src.ScannerFamily
		}
		if scanType == "" {
			scanType = "upload"
		}
		var appID *uuid.UUID
		if src.ApplicationID != uuid.Nil {
			appID = &src.ApplicationID
		}

		newID := src.ID
		if newID == uuid.Nil {
			newID = domain.NewID()
		}

		query := `
			INSERT INTO scan_source (
				id, tenant_id, name, type, scanner_family, application_id,
				categories, auth_type, bound_claims, ingestion_policy, created_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (tenant_id, name) DO UPDATE SET
				scanner_family = EXCLUDED.scanner_family,
				type = EXCLUDED.type,
				application_id = EXCLUDED.application_id,
				categories = EXCLUDED.categories,
				auth_type = EXCLUDED.auth_type,
				bound_claims = EXCLUDED.bound_claims,
				ingestion_policy = EXCLUDED.ingestion_policy,
				disabled_at = NULL
			RETURNING id`

		return tx.QueryRow(ctx, query,
			newID, src.TenantID, src.Name, scanType, src.ScannerFamily, appID,
			cats, authType, claimsJSON, policyJSON, time.Now().UTC(),
		).Scan(&id)
	})
	return id, err
}

// SaveScanSource implements apply.ConfigStore.
func (s *PostgresStore) SaveScanSource(ctx context.Context, tenantID uuid.UUID, name string, scannerFamily string, policy *domain.IngestionPolicy) (uuid.UUID, error) {
	return s.SaveScanSourceRecord(ctx, &domain.ScanSource{
		TenantID:        tenantID,
		Name:            name,
		ScannerFamily:   scannerFamily,
		Type:            scannerFamily,
		Categories:      []string{"all"},
		IngestionPolicy: policy,
	})
}

// GetScanSource retrieves the ScanSource domain entity including application binding and permitted categories.
func (s *PostgresStore) GetScanSource(ctx context.Context, tenantID, sourceID uuid.UUID) (*domain.ScanSource, error) {
	if sourceID == uuid.Nil {
		return nil, ErrNotFound
	}
	var src domain.ScanSource
	var appID *uuid.UUID
	var categories []string
	var authType, tokenHash *string
	var boundClaimsJSON []byte
	var ingestionPolicyJSON []byte
	var disabledAt *time.Time
	var appName string

	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			SELECT s.id, s.tenant_id, s.name, s.type, s.scanner_family,
			       COALESCE(s.application_id, s.default_application_id),
			       s.categories, s.auth_type, s.token_hash, s.bound_claims, s.ingestion_policy,
			       s.disabled_at, s.created_at, COALESCE(a.name, '')
			FROM scan_source s
			LEFT JOIN application a ON COALESCE(s.application_id, s.default_application_id) = a.id
			WHERE s.tenant_id = $1 AND s.id = $2`
		row := tx.QueryRow(ctx, query, tenantID, sourceID)
		err := row.Scan(
			&src.ID, &src.TenantID, &src.Name, &src.Type, &src.ScannerFamily,
			&appID, &categories, &authType, &tokenHash, &boundClaimsJSON,
			&ingestionPolicyJSON, &disabledAt, &src.CreatedAt, &appName,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if appID != nil {
			src.ApplicationID = *appID
			src.ApplicationRef = domain.ApplicationRef{Name: appName}
		}
		src.Categories = categories
		src.DisabledAt = disabledAt
		if len(ingestionPolicyJSON) > 0 && string(ingestionPolicyJSON) != "{}" {
			var p domain.IngestionPolicy
			if err := json.Unmarshal(ingestionPolicyJSON, &p); err == nil {
				src.IngestionPolicy = &p
			}
		}
		if authType != nil && *authType == "federation" && len(boundClaimsJSON) > 0 && string(boundClaimsJSON) != "{}" {
			var claims map[string]string
			if err := json.Unmarshal(boundClaimsJSON, &claims); err == nil {
				src.Auth.Federation = &domain.FederationSpec{
					BoundClaims: claims,
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &src, nil
}

// GetApplicationScanSources returns all scan sources bound to an application, including run statistics.
func (s *PostgresStore) GetApplicationScanSources(ctx context.Context, tenantID, appID uuid.UUID) ([]domain.ApplicationScanSource, error) {
	query := `
		SELECT s.id, s.name, s.type, COALESCE(s.scanner_family, ''),
		       s.categories, s.auth_type, s.created_at, s.disabled_at,
		       COALESCE(s.ingestion_policy->'trackedRefs', '[]'::jsonb),
		       COUNT(r.id)::int AS total_runs,
		       MAX(r.created_at) AS last_scan_at
		FROM scan_source s
		LEFT JOIN ingest_run r ON r.tenant_id = s.tenant_id AND r.scan_source_id = s.id
		WHERE s.tenant_id = $1 AND COALESCE(s.application_id, s.default_application_id) = $2
		GROUP BY s.id, s.name, s.type, s.scanner_family, s.categories, s.auth_type, s.created_at, s.disabled_at, s.ingestion_policy
		ORDER BY s.name ASC`

	var sources []domain.ApplicationScanSource
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, tenantID, appID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var item domain.ApplicationScanSource
			var trackedRefsJSON []byte
			var lastScanAt *time.Time
			if err := rows.Scan(
				&item.ID, &item.Name, &item.Type, &item.ScannerFamily,
				&item.Categories, &item.AuthType, &item.CreatedAt, &item.DisabledAt,
				&trackedRefsJSON, &item.TotalRuns, &lastScanAt,
			); err != nil {
				return err
			}
			item.Active = item.DisabledAt == nil
			item.LastScanAt = lastScanAt
			if len(trackedRefsJSON) > 0 {
				_ = json.Unmarshal(trackedRefsJSON, &item.TrackedRefs)
			}
			sources = append(sources, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return sources, nil
}

// GetScanSourceIngestionPolicy retrieves the ingestion policy for a scan source.
func (s *PostgresStore) GetScanSourceIngestionPolicy(ctx context.Context, tenantID, sourceID uuid.UUID) (*domain.IngestionPolicy, error) {
	if sourceID == uuid.Nil {
		return nil, nil
	}
	var raw []byte
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ingestion_policy FROM scan_source WHERE tenant_id = $1 AND id = $2`, tenantID, sourceID).Scan(&raw)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "{}" {
		return nil, nil
	}
	var policy domain.IngestionPolicy
	if err := json.Unmarshal(raw, &policy); err != nil {
		return nil, err
	}
	return &policy, nil
}

// SaveSecretMaterial stores encrypted credentials into secret_material (D4 line 30).
func (s *PostgresStore) SaveSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string, encryptedValue []byte) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `
			INSERT INTO secret_material (id, tenant_id, key, encrypted_value, version, created_at)
			VALUES ($1, $2, $3, $4, 1, $5)
			ON CONFLICT (tenant_id, key) DO UPDATE SET
				encrypted_value = EXCLUDED.encrypted_value,
				version = secret_material.version + 1`
		_, err := tx.Exec(ctx, query, domain.NewID(), tenantID, key, encryptedValue, time.Now().UTC())
		return err
	})
}

// GetSecretMaterial retrieves encrypted credentials from secret_material (D4 line 30).
func (s *PostgresStore) GetSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string) ([]byte, error) {
	var val []byte
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		query := `SELECT encrypted_value FROM secret_material WHERE tenant_id = $1 AND key = $2`
		err := tx.QueryRow(ctx, query, tenantID, key).Scan(&val)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return nil
	})
	return val, err
}

// DeleteSecretMaterialPrefix removes all secret_material rows whose key starts with prefix for a tenant (D49).
func (s *PostgresStore) DeleteSecretMaterialPrefix(ctx context.Context, tenantID uuid.UUID, prefix string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		pattern := likeEscape(prefix) + "%"
		_, err := tx.Exec(ctx, `DELETE FROM secret_material WHERE tenant_id = $1 AND key LIKE $2 ESCAPE '\'`, tenantID, pattern)
		return err
	})
}

// sendBatch runs every queued statement in one round trip, inside the open transaction. A merge batch is
// thousands of rows (D2), and one round trip per row made 10 000 results take two minutes.
func sendBatch(ctx context.Context, tx pgx.Tx, b *pgx.Batch, what string) error {
	if b.Len() == 0 {
		return nil
	}
	br := tx.SendBatch(ctx, b)
	for i := 0; i < b.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return fmt.Errorf("store: %s: %w", what, err)
		}
	}
	return br.Close()
}

// ReplaceRunResults stores the ephemeral results of a run (D10), replacing the rows of an earlier attempt.
func (s *PostgresStore) ReplaceRunResults(ctx context.Context, tenantID, runID uuid.UUID, results []*domain.IngestRunResult) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM ingest_run_result WHERE tenant_id = $1 AND ingest_run_id = $2`, tenantID, runID); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, r := range results {
			loc, _ := json.Marshal(r.Location)
			at := r.CreatedAt
			if at.IsZero() {
				at = time.Now().UTC()
			}
			batch.Queue(`INSERT INTO ingest_run_result (id, tenant_id, ingest_run_id, finding_key, is_new, is_fixed, severity, category, location, raw_payload, created_at, gate_policy, gate_reason, title)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
				domain.NewID(), tenantID, runID, r.FindingKey, r.IsNew, r.IsFixed, string(r.Severity), string(r.Category), loc, r.RawPayload, at, nonEmpty(r.GatePolicy), nonEmpty(r.GateReason), r.Title)
		}
		return sendBatch(ctx, tx, batch, "replace run results")
	})
}

// UpsertRunResults idempotently records fresh/reactivated results for a run inside a committed batch's pass so retries
// never drop findings already merged by an earlier attempt (H16).
func (s *PostgresStore) UpsertRunResults(ctx context.Context, tenantID, runID uuid.UUID, results []*domain.IngestRunResult) error {
	if len(results) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, r := range results {
			loc, _ := json.Marshal(r.Location)
			at := r.CreatedAt
			if at.IsZero() {
				at = time.Now().UTC()
			}
			batch.Queue(`INSERT INTO ingest_run_result (id, tenant_id, ingest_run_id, finding_key, is_new, is_fixed, severity, category, location, raw_payload, created_at, gate_policy, gate_reason, title)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
				ON CONFLICT (tenant_id, ingest_run_id, finding_key) DO UPDATE SET
					is_new = ingest_run_result.is_new OR EXCLUDED.is_new,
					is_fixed = EXCLUDED.is_fixed,
					severity = EXCLUDED.severity,
					category = EXCLUDED.category,
					location = EXCLUDED.location,
					raw_payload = EXCLUDED.raw_payload,
					gate_policy = COALESCE(EXCLUDED.gate_policy, ingest_run_result.gate_policy),
					gate_reason = COALESCE(EXCLUDED.gate_reason, ingest_run_result.gate_reason),
					title = EXCLUDED.title`,
				domain.NewID(), tenantID, runID, r.FindingKey, r.IsNew, r.IsFixed, string(r.Severity), string(r.Category), loc, r.RawPayload, at, nonEmpty(r.GatePolicy), nonEmpty(r.GateReason), r.Title)
		}
		return sendBatch(ctx, tx, batch, "upsert run results")
	})
}

// ListRunResults returns the ephemeral results of a run.
func (s *PostgresStore) ListRunResults(ctx context.Context, tenantID, runID uuid.UUID) ([]*domain.IngestRunResult, error) {
	var out []*domain.IngestRunResult
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT finding_key, is_new, is_fixed, severity, category, location, created_at, coalesce(gate_policy, ''), coalesce(gate_reason, ''), title
			FROM ingest_run_result WHERE tenant_id = $1 AND ingest_run_id = $2 ORDER BY is_new DESC, finding_key`, tenantID, runID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r := &domain.IngestRunResult{TenantID: tenantID, IngestRunID: runID}
			var sev, cat string
			var loc []byte
			if err := rows.Scan(&r.FindingKey, &r.IsNew, &r.IsFixed, &sev, &cat, &loc, &r.CreatedAt, &r.GatePolicy, &r.GateReason, &r.Title); err != nil {
				return err
			}
			r.Severity, r.Category = domain.Severity(sev), domain.FindingCategory(cat)
			_ = json.Unmarshal(loc, &r.Location)
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ListRunsForGate returns the runs of a source that carry a commit or an image digest, newest first (D26).
func (s *PostgresStore) ListRunsForGate(ctx context.Context, tenantID, scanSourceID uuid.UUID, commit, imageDigest string) ([]*domain.IngestRun, error) {
	var ids []uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM ingest_run
			WHERE tenant_id = $1 AND ($2::uuid IS NULL OR scan_source_id = $2)
			  AND (($3 <> '' AND context->>'commit' = $3) OR ($4 <> '' AND context->>'image_digest' = $4))
			ORDER BY created_at DESC LIMIT 200`, tenantID, nilIfZero(scanSourceID), commit, imageDigest)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	var out []*domain.IngestRun
	for _, id := range ids {
		r, err := s.GetIngestRun(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func nilIfZero(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// ListRunScopes returns the scanner families a run reported on.
func (s *PostgresStore) ListRunScopes(ctx context.Context, tenantID, runID uuid.UUID) ([]string, error) {
	var out []string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT scanner_family FROM ingest_run_scope WHERE tenant_id = $1 AND ingest_run_id = $2`, tenantID, runID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f string
			if err := rows.Scan(&f); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// ListIngestRuns returns runs newest first with keyset pagination on (created_at, id).
func (s *PostgresStore) ListIngestRuns(ctx context.Context, tenantID uuid.UUID, limit int, after *RunPosition) ([]*domain.IngestRun, error) {
	var ids []uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q := `SELECT id FROM ingest_run WHERE tenant_id = $1`
		args := []any{tenantID}
		if after != nil {
			q += ` AND (created_at, id) < ($2, $3)`
			args = append(args, after.CreatedAt, after.ID)
		}
		q += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT %d`, limit)
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make([]*domain.IngestRun, 0, len(ids))
	for _, id := range ids {
		r, err := s.GetIngestRun(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// GetDispositionedScopeFindings returns findings a person decided on that are still detected (D18).
func (s *PostgresStore) GetDispositionedScopeFindings(ctx context.Context, tenantID, assetID uuid.UUID, track string) ([]*domain.Finding, error) {
	var findings []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding
			WHERE tenant_id = $1 AND asset_id = $2 AND track = $3 AND detection = 'present'
			  AND state IN ('risk_accepted', 'not_affected', 'out_of_scope', 'duplicate') FOR UPDATE`, tenantID, assetID, track)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			findings = append(findings, f)
		}
		return rows.Err()
	})
	return findings, err
}

// UpdateFindingTriage writes a human decision (D18) and its timeline events in one transaction. It sets only
// the triage columns, so it cannot undo what an ingest wrote to the others, and it applies only if the finding is
// still at expectedVersion (ErrVersionConflict otherwise).
func (s *PostgresStore) UpdateFindingTriage(ctx context.Context, tenantID uuid.UUID, f *domain.Finding, expectedVersion int, events []*domain.FindingEvent) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var resolution *string
		if f.Resolution != nil {
			r := string(*f.Resolution)
			resolution = &r
		}
		prev, reason, just, impact := nonEmpty(string(f.PreviousState)), nonEmpty(f.StateReason), nonEmpty(f.Justification), nonEmpty(f.ImpactStatement)
		override := f.SeverityOverrideReason
		tags := f.Tags
		if tags == nil {
			tags = []string{}
		}
		tag, err := tx.Exec(ctx, `
			UPDATE finding SET
				state = $4, previous_state = $5, state_reason = $6, resolution = $7, resolved_at = $8,
				justification = $9, impact_statement = $10, duplicate_of_id = $11,
				severity = $12, severity_override_reason = $13, tags = $14, reopened_count = $15, risk_acceptance_id = $16,
				risk_score = $17, risk_band = $18, sla_due_date = $19, sla_paused_at = $20, sla_breached_at = $21, sla_start = $22,
				sla_warned_at = CASE WHEN sla_due_date IS DISTINCT FROM $19 THEN NULL ELSE sla_warned_at END,
				owner = $23,
				-- D186: a person who changes the owner decides it; CODEOWNERS no longer replaces it.
				owner_source = CASE WHEN owner IS DISTINCT FROM $23 THEN 'manual' ELSE owner_source END,
				-- D264: the same for the team.
				team = $26, team_source = CASE WHEN coalesce(team, '') IS DISTINCT FROM coalesce($26, '') THEN 'manual' ELSE team_source END,
				cross_tool = $24, decision = $25,
				version = version + 1, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2 AND version = $3`,
			tenantID, f.ID, expectedVersion,
			string(f.State), prev, reason, resolution, f.ResolvedAt,
			just, impact, f.DuplicateOfID,
			string(f.Severity), override, tags, f.ReopenedCount, f.RiskAcceptanceID,
			f.RiskScore, riskBand(f), f.SLADue, f.SLAPausedAt, f.SLABreachedAt, f.SLAStart, nonEmpty(f.Owner), nonEmpty(f.CrossTool), nonEmpty(f.Decision), nonEmpty(f.Team))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM finding WHERE tenant_id = $1 AND id = $2)`, tenantID, f.ID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			return ErrVersionConflict
		}
		f.Version = expectedVersion + 1
		batch := &pgx.Batch{}
		for _, ev := range events {
			id := ev.ID
			if id == domain.NilID {
				id = domain.NewID()
			}
			batch.Queue(`INSERT INTO finding_event (id, tenant_id, finding_id, at, actor, type, "from", "to", note)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, id, tenantID, ev.FindingID, ev.At, ev.Actor, ev.Type, ev.From, ev.To, ev.Note)
		}
		return sendBatch(ctx, tx, batch, "record triage events")
	})
}

// nonEmpty maps an empty string to NULL.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

const acceptanceCols = `id, tenant_id, decision, justification, coalesce(impact_statement, ''), owner, requester, coalesce(approver, ''),
	status, expires_at, on_expiry, restart_sla_on_expiry, coalesce(decision_note, ''), created_at, decided_at, coalesce(exception_ref, '')`

func scanAcceptance(row pgx.Row) (*domain.RiskAcceptance, error) {
	var ra domain.RiskAcceptance
	var status string
	if err := row.Scan(&ra.ID, &ra.TenantID, &ra.Decision, &ra.Justification, &ra.ImpactStatement, &ra.Owner, &ra.Requester, &ra.Approver,
		&status, &ra.ExpiresAt, &ra.OnExpiry, &ra.RestartSLAOnExpiry, &ra.DecisionNote, &ra.CreatedAt, &ra.DecidedAt, &ra.ExceptionRef); err != nil {
		return nil, err
	}
	ra.Status = domain.RiskAcceptanceStatus(status)
	return &ra, nil
}

// CreateRiskAcceptance stores an acceptance and the findings it covers in one transaction.
func (s *PostgresStore) CreateRiskAcceptance(ctx context.Context, tenantID uuid.UUID, ra *domain.RiskAcceptance) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO risk_acceptance (id, tenant_id, decision, justification, impact_statement, owner, requester, approver, status,
				expires_at, on_expiry, restart_sla_on_expiry, decision_note, created_at, decided_at, exception_ref)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
			ra.ID, tenantID, ra.Decision, ra.Justification, nonEmpty(ra.ImpactStatement), ra.Owner, ra.Requester, nonEmpty(ra.Approver),
			string(ra.Status), ra.ExpiresAt, ra.OnExpiry, ra.RestartSLAOnExpiry, nonEmpty(ra.DecisionNote), ra.CreatedAt, ra.DecidedAt, nonEmpty(ra.ExceptionRef)); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, fid := range ra.FindingIDs {
			batch.Queue(`INSERT INTO risk_acceptance_finding (tenant_id, risk_acceptance_id, finding_id) VALUES ($1, $2, $3)`, tenantID, ra.ID, fid)
		}
		return sendBatch(ctx, tx, batch, "link findings to the risk acceptance")
	})
}

func (s *PostgresStore) loadAcceptanceFindings(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, ras ...*domain.RiskAcceptance) error {
	for _, ra := range ras {
		rows, err := tx.Query(ctx, `SELECT finding_id FROM risk_acceptance_finding WHERE tenant_id = $1 AND risk_acceptance_id = $2 ORDER BY finding_id`, tenantID, ra.ID)
		if err != nil {
			return err
		}
		ra.FindingIDs = []uuid.UUID{}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ra.FindingIDs = append(ra.FindingIDs, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

// GetRiskAcceptance returns one acceptance with its findings.
func (s *PostgresStore) GetRiskAcceptance(ctx context.Context, tenantID, id uuid.UUID) (*domain.RiskAcceptance, error) {
	var ra *domain.RiskAcceptance
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		ra, err = scanAcceptance(tx.QueryRow(ctx, `SELECT `+acceptanceCols+` FROM risk_acceptance WHERE tenant_id = $1 AND id = $2`, tenantID, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.loadAcceptanceFindings(ctx, tx, tenantID, ra)
	})
	return ra, err
}

// ListRiskAcceptances returns acceptances newest first, optionally of one status.
func (s *PostgresStore) ListRiskAcceptances(ctx context.Context, tenantID uuid.UUID, status domain.RiskAcceptanceStatus, limit int) ([]*domain.RiskAcceptance, error) {
	var out []*domain.RiskAcceptance
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+acceptanceCols+` FROM risk_acceptance
			WHERE tenant_id = $1 AND ($2 = '' OR status = $2) ORDER BY created_at DESC, id DESC LIMIT $3`, tenantID, string(status), limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			ra, err := scanAcceptance(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, ra)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		return s.loadAcceptanceFindings(ctx, tx, tenantID, out...)
	})
	return out, err
}

// SetRiskAcceptanceStatus moves an acceptance between statuses, only from the expected one.
func (s *PostgresStore) SetRiskAcceptanceStatus(ctx context.Context, tenantID, id uuid.UUID, from, to domain.RiskAcceptanceStatus, by, note string, at time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE risk_acceptance SET status = $4, approver = COALESCE($5, approver), decision_note = COALESCE($6, decision_note), decided_at = $7
			WHERE tenant_id = $1 AND id = $2 AND status = $3`, tenantID, id, string(from), string(to), nonEmpty(by), nonEmpty(note), at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM risk_acceptance WHERE tenant_id = $1 AND id = $2)`, tenantID, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			return ErrVersionConflict
		}
		return nil
	})
}

// FindingsUnderAcceptance maps each finding to the pending or approved acceptance that covers it.
func (s *PostgresStore) FindingsUnderAcceptance(ctx context.Context, tenantID uuid.UUID, findingIDs []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	out := map[uuid.UUID]uuid.UUID{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT f.finding_id, f.risk_acceptance_id FROM risk_acceptance_finding f
			JOIN risk_acceptance r ON r.id = f.risk_acceptance_id AND r.tenant_id = f.tenant_id
			WHERE f.tenant_id = $1 AND f.finding_id = ANY($2) AND r.status IN ('pending', 'approved')`, tenantID, findingIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var fid, rid uuid.UUID
			if err := rows.Scan(&fid, &rid); err != nil {
				return err
			}
			out[fid] = rid
		}
		return rows.Err()
	})
	return out, err
}

// ListDueAcceptances returns the approved acceptances whose expiry has passed.
func (s *PostgresStore) ListDueAcceptances(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]*domain.RiskAcceptance, error) {
	var out []*domain.RiskAcceptance
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+acceptanceCols+` FROM risk_acceptance
			WHERE tenant_id = $1 AND status = 'approved' AND expires_at <= $2 ORDER BY expires_at LIMIT 500`, tenantID, now)
		if err != nil {
			return err
		}
		for rows.Next() {
			ra, err := scanAcceptance(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, ra)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		return s.loadAcceptanceFindings(ctx, tx, tenantID, out...)
	})
	return out, err
}

// TenantsWithDueAcceptances lists tenants that have an approved acceptance past its expiry. It reads across
// tenants, so it only works through a role that bypasses row-level security (rampart_system).
func (s *PostgresStore) TenantsWithDueAcceptances(ctx context.Context, now time.Time) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT tenant_id FROM risk_acceptance WHERE status = 'approved' AND expires_at <= $1`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// GetTenantSettings reads tenant.settings with the defaults filled in.
func (s *PostgresStore) GetTenantSettings(ctx context.Context, tenantID uuid.UUID) (domain.TenantSettings, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT settings FROM tenant WHERE id = $1`, tenantID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.TenantSettings{}, ErrNotFound
	}
	if err != nil {
		return domain.TenantSettings{}, err
	}
	return domain.ParseTenantSettings(raw), nil
}

// SaveTenantSettings writes the settings of the caller's tenant through set_tenant_settings: the application role
// may not write `tenant` (D4), and this function writes that one column of that one row.
func (s *PostgresStore) SaveTenantSettings(ctx context.Context, tenantID uuid.UUID, settings domain.TenantSettings) error {
	raw, _ := json.Marshal(settings)
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT set_tenant_settings($1::jsonb)`, raw)
		return err
	})
}

// riskBand is the band to store: low when the finding has not been scored yet.
func riskBand(f *domain.Finding) string {
	if f.RiskBand == "" {
		return string(domain.SeverityLow)
	}
	return string(f.RiskBand)
}

// GetApplication returns one application by id.
func (s *PostgresStore) GetApplication(ctx context.Context, tenantID, id uuid.UUID) (*domain.Application, error) {
	var app domain.Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := scanApplication(tx.QueryRow(ctx, `SELECT `+applicationCols+`
			FROM application WHERE tenant_id = $1 AND id = $2`, tenantID, id), &app)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &app, nil
}

// ListTenantIDs lists every tenant. It reads across tenants, so it is for rampart_system.
func (s *PostgresStore) ListTenantIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM tenant ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListFindingsForRescore pages active or accepted findings that carry a vulnerability id.
func (s *PostgresStore) ListFindingsForRescore(ctx context.Context, tenantID, after uuid.UUID, limit int) ([]*domain.Finding, error) {
	var out []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding
			WHERE tenant_id = $1 AND id > $2 AND vulnerability_id IS NOT NULL
			  AND state IN ('open', 'under_investigation', 'affected', 'risk_accepted')
			ORDER BY id LIMIT $3`, tenantID, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// UpdateFindingRisk stores the scoring fields of findings, and nothing else (no version bump: a re-score is not a decision). A finding that
// somebody changed since it was read is left as it is, and domain.ErrStaleFindings says so after the others are stored.
func (s *PostgresStore) UpdateFindingRisk(ctx context.Context, tenantID uuid.UUID, fs []*domain.Finding) error {
	if len(fs) == 0 {
		return nil
	}
	stale := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, f := range fs {
			batch.Queue(`UPDATE finding SET risk_score = $3, risk_band = $4, kev = $5, epss_bucket = $6, sla_start = $7,
				sla_warned_at = CASE WHEN sla_due_date IS DISTINCT FROM $8 THEN NULL ELSE sla_warned_at END, sla_due_date = $8, decision = $9
				WHERE tenant_id = $1 AND id = $2 AND version = $10`, tenantID, f.ID, f.RiskScore, riskBand(f), f.KEV, nonEmpty(f.EPSSBucket), f.SLAStart, f.SLADue, nonEmpty(f.Decision), f.Version)
		}
		br := tx.SendBatch(ctx, batch)
		for range batch.Len() {
			tag, err := br.Exec()
			if err != nil {
				_ = br.Close()
				return fmt.Errorf("store: update finding risk: %w", err)
			}
			if tag.RowsAffected() == 0 {
				stale++
			}
		}
		return br.Close()
	})
	if err == nil && stale > 0 {
		err = fmt.Errorf("%w: %d of %d", domain.ErrStaleFindings, stale, len(fs))
	}
	return err
}

// MarkSLABreaches marks active, unpaused findings whose due date has passed.
func (s *PostgresStore) MarkSLABreaches(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE finding SET sla_breached_at = $2
			WHERE tenant_id = $1 AND state IN ('open', 'under_investigation', 'affected')
			  AND sla_due_date IS NOT NULL AND sla_due_date <= $2 AND sla_breached_at IS NULL AND sla_paused_at IS NULL
			RETURNING id`, tenantID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	return ids, err
}

// SaveSLAPolicy stores an SLAPolicy of a tenant (the operator's write, through rampart_system). When the spec
// changed and is valid, every due date of the tenant must be recomputed: the flag says so.
func (s *PostgresStore) SaveSLAPolicy(ctx context.Context, tenantID uuid.UUID, p apply.PolicyObject) error {
	return s.savePolicy(ctx, tenantID, "sla", p)
}

// SaveRiskPolicy stores a tenant's RiskPolicy like an SLAPolicy (D62): an invalid spec keeps the one in force.
func (s *PostgresStore) SaveRiskPolicy(ctx context.Context, tenantID uuid.UUID, p apply.PolicyObject) error {
	return s.savePolicy(ctx, tenantID, "risk", p)
}

// SaveTenantPolicy stores a tenant policy object of any kind ("sla", "risk", "compliance") with the rule of
// SaveSLAPolicy: an invalid spec is kept with its reason, and the last valid spec stays in force (D41, D102). Only
// sla and risk move scores and due dates; a ComplianceFramework never asks for a recompute.
func (s *PostgresStore) SaveTenantPolicy(ctx context.Context, tenantID uuid.UUID, kind string, p apply.PolicyObject) error {
	return s.savePolicy(ctx, tenantID, kind, p)
}

func (s *PostgresStore) savePolicy(ctx context.Context, tenantID uuid.UUID, kind string, p apply.PolicyObject) error {
	spec := p.Spec
	if len(spec) == 0 {
		spec = []byte("{}")
	}
	var applied any
	if p.Error == "" {
		applied = spec
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO policy_object (id, tenant_id, kind, namespace, name, spec, applied_spec, compiled_ok, compile_error, generation, recompute_needed, updated_at)
		VALUES ($1, $2, $10, $3, $4, $5, $9::jsonb, $6, $7, $8, $6 AND $11, NOW())
		ON CONFLICT (tenant_id, kind, namespace, name) DO UPDATE SET
			-- Only a valid spec that differs from the one in force moves scores and due dates.
			recompute_needed = policy_object.recompute_needed OR
				($11 AND EXCLUDED.compiled_ok AND policy_object.applied_spec IS DISTINCT FROM EXCLUDED.applied_spec),
			applied_spec = COALESCE(EXCLUDED.applied_spec, policy_object.applied_spec),
			spec = EXCLUDED.spec, compiled_ok = EXCLUDED.compiled_ok, compile_error = EXCLUDED.compile_error,
			generation = EXCLUDED.generation, updated_at = NOW()`,
		domain.NewID(), tenantID, p.Namespace, p.Name, spec, p.Error == "", nonEmpty(p.Error), p.Generation, applied, kind,
		rescores(kind))
	return err
}

// GetSLAPolicySpec returns the spec in force for a tenant: the last valid spec of the policy named "default",
// else of the one whose name sorts first; then the cluster default (D62). found is false when neither exists and
// the built-in policy applies (docs/06 section 4).
func (s *PostgresStore) GetSLAPolicySpec(ctx context.Context, tenantID uuid.UUID) ([]byte, bool, error) {
	return s.policySpec(ctx, tenantID, "sla")
}

// GetRiskPolicySpec is GetSLAPolicySpec for the RiskPolicy (D62).
func (s *PostgresStore) GetRiskPolicySpec(ctx context.Context, tenantID uuid.UUID) ([]byte, bool, error) {
	return s.policySpec(ctx, tenantID, "risk")
}

func (s *PostgresStore) policySpec(ctx context.Context, tenantID uuid.UUID, kind string) ([]byte, bool, error) {
	var spec []byte
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT applied_spec FROM policy_object
			WHERE tenant_id = $1 AND kind = $2 AND applied_spec IS NOT NULL
			ORDER BY (name = 'default') DESC, name, namespace LIMIT 1`, tenantID, kind).Scan(&spec)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return tx.QueryRow(ctx, `SELECT applied_spec FROM cluster_policy
			WHERE kind = $1 AND applied_spec IS NOT NULL
			ORDER BY (name = 'default') DESC, name LIMIT 1`, kind).Scan(&spec)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	return spec, err == nil, err
}

// rescores says whether a policy of this kind moves scores or due dates: SLA and risk policies do; a feed mirror
// (D86) and a compliance framework (D102) do not.
func rescores(kind string) bool { return kind == "sla" || kind == "risk" }

// SaveClusterPolicy stores a ClusterRiskPolicy or ClusterSLAPolicy (D62). When the spec in force changes, every
// application of every tenant is flagged, so the SLA sweep re-scores them all: a cluster default is everybody's
// policy unless a tenant has its own. It writes across tenants: rampart_system.
func (s *PostgresStore) SaveClusterPolicy(ctx context.Context, kind string, p apply.PolicyObject) error {
	spec := p.Spec
	if len(spec) == 0 {
		spec = []byte("{}")
	}
	var applied any
	if p.Error == "" {
		applied = spec
	}
	return s.withSystemTx(ctx, func(tx pgx.Tx) error {
		// Whether the spec in force changes, decided against the row as it was (locked), before writing.
		changed := p.Error == ""
		if changed {
			var differs bool
			err := tx.QueryRow(ctx, `SELECT applied_spec IS DISTINCT FROM $3::jsonb FROM cluster_policy WHERE kind = $1 AND name = $2 FOR UPDATE`,
				kind, p.Name, spec).Scan(&differs)
			switch {
			case err == nil:
				changed = differs
			case !errors.Is(err, pgx.ErrNoRows):
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO cluster_policy (kind, name, spec, applied_spec, compiled_ok, compile_error, generation, updated_at)
			VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, NOW())
			ON CONFLICT (kind, name) DO UPDATE SET
				applied_spec = COALESCE(EXCLUDED.applied_spec, cluster_policy.applied_spec),
				spec = EXCLUDED.spec, compiled_ok = EXCLUDED.compiled_ok, compile_error = EXCLUDED.compile_error,
				generation = EXCLUDED.generation, updated_at = NOW()`,
			kind, p.Name, spec, applied, p.Error == "", nonEmpty(p.Error), p.Generation); err != nil {
			return err
		}
		if !changed || !rescores(kind) { // a feed mirror or a framework changes no score (D86, D102)
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE application SET rescore_needed = TRUE`)
		return err
	})
}

// GetClusterFeedMirror returns the ClusterFeedMirror in force (D86): the one named default, else the first by
// name, as for other policies (D41); nil when there is none. Only a spec that passed validation is in force.
func (s *PostgresStore) GetClusterFeedMirror(ctx context.Context) (*domain.FeedMirrorSpec, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT applied_spec FROM cluster_policy WHERE kind = 'feeds' AND applied_spec IS NOT NULL
		ORDER BY (name = 'default') DESC, name LIMIT 1`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return domain.ParseFeedMirrorSpec(raw)
}

// ListFeedStates returns the status of all tracked threat feeds.
func (s *PostgresStore) ListFeedStates(ctx context.Context) ([]domain.FeedState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT feed, cursor, last_sync, records, status, error, queue_position, started_at, finished_at, duration_ms, progress
		FROM feed_state ORDER BY feed ASC`)
	if err != nil {
		return nil, fmt.Errorf("listing feed states: %w", err)
	}
	defer rows.Close()

	var states []domain.FeedState
	for rows.Next() {
		var st domain.FeedState
		if err := rows.Scan(&st.Feed, &st.Cursor, &st.LastSync, &st.Records, &st.Status, &st.Error, &st.QueuePosition, &st.StartedAt, &st.FinishedAt, &st.DurationMs, &st.Progress); err != nil {
			return nil, err
		}
		states = append(states, st)
	}
	return states, rows.Err()
}

// FeedFirstSync is when the data of a feed was there for the first time: nil when it never was, or when that was before
// Rampart recorded it (schema 108).
func (s *PostgresStore) FeedFirstSync(ctx context.Context, feed string) (*time.Time, error) {
	var at *time.Time
	err := s.pool.QueryRow(ctx, `SELECT first_sync FROM feed_state WHERE feed = $1`, feed).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return at, err
}

// DeleteClusterPolicy removes a cluster policy; every tenant is re-scored against what is left.
func (s *PostgresStore) DeleteClusterPolicy(ctx context.Context, kind, name string) error {
	return s.withSystemTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM cluster_policy WHERE kind = $1 AND name = $2`, kind, name)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if kind == automation.Kind {
			_, err = tx.Exec(ctx, `DELETE FROM automation_match WHERE policy_ref = $1`, automation.Ref("cluster", "", name))
			return err
		}
		if !rescores(kind) { // a framework or a licence group moves no score (D102, D158)
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE application SET rescore_needed = TRUE`)
		return err
	})
}

// TenantsNeedingSLARecompute lists the tenants whose SLA policy changed (D41) or one of whose applications changed
// the context the score uses or received assets (D55, D56). It reads across tenants: rampart_system.
func (s *PostgresStore) TenantsNeedingSLARecompute(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id FROM policy_object WHERE kind IN ('sla', 'risk') AND recompute_needed
		UNION SELECT tenant_id FROM application WHERE rescore_needed`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SLARecomputeMark holds the version (xmin) of every flagged row by its id. Flagging a row again, also one that is flagged, makes a new
// version of it.
func (s *PostgresStore) SLARecomputeMark(ctx context.Context, tenantID uuid.UUID) (string, error) {
	var mark string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(jsonb_object_agg(id, version), '{}')::text FROM (
				SELECT id::text AS id, xmin::text AS version FROM policy_object WHERE tenant_id = $1 AND kind IN ('sla', 'risk') AND recompute_needed
				UNION ALL SELECT id::text, xmin::text FROM application WHERE tenant_id = $1 AND rescore_needed) AS flagged`, tenantID).Scan(&mark)
	})
	return mark, err
}

// ClearSLARecompute says that the due dates of a tenant now follow the policies that mark names. A row that was written since then keeps
// its flag.
func (s *PostgresStore) ClearSLARecompute(ctx context.Context, tenantID uuid.UUID, mark string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE policy_object SET recompute_needed = FALSE
			WHERE tenant_id = $1 AND kind IN ('sla', 'risk') AND recompute_needed AND $2::jsonb ->> id::text = xmin::text`, tenantID, mark); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE application SET rescore_needed = FALSE
			WHERE tenant_id = $1 AND rescore_needed AND $2::jsonb ->> id::text = xmin::text`, tenantID, mark)
		return err
	})
}

// ListActiveFindings pages the active findings of a tenant.
func (s *PostgresStore) ListActiveFindings(ctx context.Context, tenantID, after uuid.UUID, limit int) ([]*domain.Finding, error) {
	var out []*domain.Finding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+findingCols+` FROM finding
			WHERE tenant_id = $1 AND id > $2 AND state IN ('open', 'under_investigation', 'affected') ORDER BY id LIMIT $3`, tenantID, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// ListApplicationSelectors returns the applications of a tenant that declare selectors (D56) or name a machine (D207).
func (s *PostgresStore) ListApplicationSelectors(ctx context.Context, tenantID uuid.UUID) ([]normalize.AppSelectors, error) {
	var out []normalize.AppSelectors
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, slug, hostname, selectors FROM application WHERE tenant_id = $1 AND (selectors <> '{}'::jsonb OR hostname <> '')`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a normalize.AppSelectors
			var raw []byte
			if err := rows.Scan(&a.ID, &a.Slug, &a.Hostname, &raw); err != nil {
				return err
			}
			if json.Unmarshal(raw, &a.Selectors) == nil && (!a.Selectors.Empty() || a.Hostname != "") {
				out = append(out, a)
			}
		}
		return rows.Err()
	})
	return out, err
}

// MoveAssetToApplication attaches an asset to an application and, in the same transaction, moves the asset's
// findings with it, so no finding points at an application its asset left (D36 invariant). The application is
// flagged so the SLA sweep re-scores the findings in their new context (D55). It returns false when the asset
// was already there.
func (s *PostgresStore) MoveAssetToApplication(ctx context.Context, tenantID, assetID, appID uuid.UUID) (bool, error) {
	moved := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE asset SET application_id = $3 WHERE tenant_id = $1 AND id = $2 AND application_id IS DISTINCT FROM $3`,
			tenantID, assetID, appID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		moved = true
		tag, err = tx.Exec(ctx, `UPDATE finding f SET application_id = $3, hierarchy_path = a.hierarchy_path, updated_at = NOW()
			FROM application a
			WHERE f.tenant_id = $1 AND f.asset_id = $2 AND a.tenant_id = $1 AND a.id = $3 AND f.application_id IS DISTINCT FROM $3`,
			tenantID, assetID, appID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE application SET rescore_needed = TRUE WHERE tenant_id = $1 AND id = $2`, tenantID, appID)
		return err
	})
	return moved, err
}

// ReassignUnassignedAssets moves every repository, image and host asset that has no application, or sits in the
// tenant's Unassigned application, to the application whose selectors (D56) or host name (D207) claim it. Assets a person, an upload
// or a selector already placed elsewhere stay where they are. It returns how many moved.
func (s *PostgresStore) ReassignUnassignedAssets(ctx context.Context, tenantID uuid.UUID) (int, error) {
	apps, err := s.ListApplicationSelectors(ctx, tenantID)
	if err != nil || len(apps) == 0 {
		return 0, err
	}
	type cand struct {
		id  uuid.UUID
		typ domain.AssetType
		key string
	}
	var cands []cand
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT a.id, a.type, a.key FROM asset a
			LEFT JOIN application u ON u.id = a.application_id
			WHERE a.tenant_id = $1 AND a.type IN ('repository', 'image', 'host')
			  AND (a.application_id IS NULL OR u.slug = 'unassigned')`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c cand
			var typ string
			if err := rows.Scan(&c.id, &typ, &c.key); err != nil {
				return err
			}
			c.typ = domain.AssetType(typ)
			cands = append(cands, c)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range cands {
		appID, ok := normalize.MatchApplication(apps, c.typ, c.key)
		if !ok {
			continue
		}
		moved, err := s.moveAssetIfUnassigned(ctx, tenantID, c.id, appID)
		if err != nil {
			return n, err
		}
		if moved {
			n++
		}
	}
	return n, nil
}

// moveAssetIfUnassigned atomically assigns an asset only if it is still unassigned (02-084).
func (s *PostgresStore) moveAssetIfUnassigned(ctx context.Context, tenantID, assetID, appID uuid.UUID) (bool, error) {
	moved := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE asset a SET application_id = $3
			WHERE a.tenant_id = $1 AND a.id = $2
			  AND a.application_id IS DISTINCT FROM $3
			  AND (a.application_id IS NULL OR EXISTS (SELECT 1 FROM application u WHERE u.tenant_id = $1 AND u.id = a.application_id AND u.slug = 'unassigned'))`,
			tenantID, assetID, appID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		moved = true
		tag, err = tx.Exec(ctx, `UPDATE finding f SET application_id = $3, hierarchy_path = a.hierarchy_path, updated_at = NOW()
			FROM application a
			WHERE f.tenant_id = $1 AND f.asset_id = $2 AND a.tenant_id = $1 AND a.id = $3 AND f.application_id IS DISTINCT FROM $3`,
			tenantID, assetID, appID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE application SET rescore_needed = TRUE WHERE tenant_id = $1 AND id = $2`, tenantID, appID)
		return err
	})
	return moved, err
}

// DecisionsOnOtherTracks returns, for each lineage key, a finding of the same asset on another track that a
// person decided is not_affected or out_of_scope (D57), the most recently changed one when there are several.
func (s *PostgresStore) DecisionsOnOtherTracks(ctx context.Context, tenantID, assetID uuid.UUID, track string, lineageKeys []string) (map[string]*domain.Finding, error) {
	out := map[string]*domain.Finding{}
	if len(lineageKeys) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (lineage_key) lineage_key, `+findingCols+`
			FROM finding
			WHERE tenant_id = $1 AND asset_id = $2 AND track <> $3 AND lineage_key = ANY($4)
			  AND state IN ('not_affected', 'out_of_scope')
			ORDER BY lineage_key, updated_at DESC`, tenantID, assetID, track, lineageKeys)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			f, err := scanFinding(prefixed{rows, &key})
			if err != nil {
				return err
			}
			out[key] = f
		}
		return rows.Err()
	})
	return out, err
}

// prefixed lets scanFinding read a row that has one extra column in front.
type prefixed struct {
	row   pgx.Row
	first any
}

func (p prefixed) Scan(dest ...any) error { return p.row.Scan(append([]any{p.first}, dest...)...) }

// ReserveAction reserves a side effect (ticket, notification) in action_ledger so a retried
// or repeated event cannot create a second ticket (docs/16 D25). One that was dropped because the finding was closed can be
// reserved again: the finding came back (D281).
func (s *PostgresStore) ReserveAction(ctx context.Context, tenantID, policyID, findingID uuid.UUID, action string) (bool, error) {
	var reserved bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO action_ledger (tenant_id, policy_id, finding_id, action, created_at, status, next_attempt_at, updated_at)
			VALUES ($1, $2, $3, $4, NOW(), 'reserved', NOW(), NOW())
			ON CONFLICT (tenant_id, policy_id, finding_id, action) DO UPDATE
			SET status = 'reserved', attempts = 0, last_error = NULL, called_at = NULL, created_at = NOW(), next_attempt_at = NOW(), updated_at = NOW()
			WHERE action_ledger.status = 'skipped' AND (action_ledger.last_error = $5 OR `+wasClosed+`)
		`, tenantID, policyID, findingID, action, domain.TicketSkipNotOpen)
		if err != nil {
			return err
		}
		reserved = tag.RowsAffected() > 0
		return nil
	})
	return reserved, err
}
