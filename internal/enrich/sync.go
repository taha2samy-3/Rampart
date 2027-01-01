package enrich

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/domain"
)

// FeedState records the synchronization status of an external threat intelligence feed.
type FeedState = domain.FeedState

// OSVRecord represents the Open Source Vulnerabilities schema.
type OSVRecord struct {
	ID         string          `json:"id"`
	Aliases    []string        `json:"aliases"`
	Upstream   []string        `json:"upstream"` // the vulnerabilities a distribution's advisory is about (D215)
	Summary    string          `json:"summary"`
	Details    string          `json:"details"`
	Published  string          `json:"published"`
	Modified   string          `json:"modified"`
	Affected   json.RawMessage `json:"affected"`
	References json.RawMessage `json:"references"`
	Withdrawn  string          `json:"withdrawn"`
	Severity   []osvSeverity   `json:"severity"`

	raw  json.RawMessage // the record as read, kept when the sync stores full payloads (storageMode full)
	size int             // how long the JSON was that it was read from
}

// readOSVRecord decodes a record of an archive; false for one that cannot be read.
func readOSVRecord(b []byte, full bool) (OSVRecord, bool) {
	var rec OSVRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.ID == "" {
		return rec, false
	}
	if rec.size = len(b); full {
		rec.raw = b
	}
	return rec, true
}

// osvBatch holds records until there are enough of them, by number or by what they weigh.
type osvBatch struct {
	recs  []OSVRecord
	bytes int
}

const (
	osvBatchRecords = 1000
	osvBatchBytes   = 64 << 20
)

// add says whether the batch is full with rec.
func (b *osvBatch) add(rec OSVRecord) bool {
	b.recs = append(b.recs, rec)
	b.bytes += rec.size
	return len(b.recs) >= osvBatchRecords || b.bytes >= osvBatchBytes
}

func (b *osvBatch) empty() {
	clear(b.recs)
	b.recs, b.bytes = b.recs[:0], 0
}

// osvWrite says how a batch of OSV records is written.
type osvWrite struct {
	source string // the feed that wrote them: osv, or the name of a custom osv-zip feed; recorded on the aliases
	full   bool   // storageMode full: keep the whole record in vulnerability.source_payloads
}

// FeedSyncer writes global intelligence tables as rampart_system (D19).
type FeedSyncer struct {
	pool *pgxpool.Pool

	mu      sync.Mutex
	results []FeedResult         // what each feed did in the round under way (SyncAll)
	starts  map[string]time.Time // when each feed's step began in this round (begin)
	began   int                  // how many feeds this round began (begin)
	planned []string             // the feeds this round was to run, in order (SyncAll)

	advisoryClient *AdvisoryClient
	precedence     []string // ClusterFeed.spec.sourcePrecedence (SetPrecedence)
}

// NewFeedSyncer creates a new FeedSyncer backed by a system-privileged connection pool.
func NewFeedSyncer(pool *pgxpool.Pool) *FeedSyncer {
	return &FeedSyncer{
		pool:           pool,
		advisoryClient: NewAdvisoryClient(),
	}
}

// SyncKEV ingests the official CISA KEV JSON catalog into global vulnerability table (D19).
func (s *FeedSyncer) SyncKEV(ctx context.Context, r io.Reader) (int, error) {
	var catalog struct {
		Vulnerabilities []struct {
			CveID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			ShortDescription           string `json:"shortDescription"`
			RequiredAction             string `json:"requiredAction"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}

	dec := json.NewDecoder(r)
	if err := dec.Decode(&catalog); err != nil {
		s.recordFeedError(ctx, "cisa_kev", err)
		return 0, fmt.Errorf("enrich: failed to parse KEV JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		err = fmt.Errorf("unexpected trailing data after KEV JSON document")
		s.recordFeedError(ctx, "cisa_kev", err)
		return 0, fmt.Errorf("enrich: %w", err)
	}

	const batchSize = 1000
	count := 0
	vulns := catalog.Vulnerabilities
	if len(vulns) == 0 {
		s.recordFeedError(ctx, "cisa_kev", errNoRecords)
		return 0, fmt.Errorf("enrich: KEV: %w", errNoRecords)
	}
	listed := make([]string, 0, len(vulns))
	textRule, textOrder := descriptionRule("'kev'", "$7::text[]"), s.order(domain.FieldDescription)

	for i := 0; i < len(vulns); i += batchSize {
		end := i + batchSize
		if end > len(vulns) {
			end = len(vulns)
		}
		chunk := vulns[i:end]

		batch := &pgx.Batch{}
		for _, v := range chunk {
			cve := strings.ToUpper(strings.TrimSpace(v.CveID))
			if cve == "" {
				continue
			}
			listed = append(listed, cve)

			var dateAdded *time.Time
			if v.DateAdded != "" {
				t, err := time.Parse("2006-01-02", v.DateAdded)
				if err != nil {
					return 0, fmt.Errorf("kev: invalid dateAdded %q for %s: %w", v.DateAdded, cve, err)
				}
				dateAdded = &t
			}

			var dueDate *time.Time
			if v.DueDate != "" {
				t, err := time.Parse("2006-01-02", v.DueDate)
				if err != nil {
					return 0, fmt.Errorf("kev: invalid dueDate %q for %s: %w", v.DueDate, cve, err)
				}
				dueDate = &t
			}

			ransomware := strings.EqualFold(v.KnownRansomwareCampaignUse, "known")

			batch.Queue(`
				INSERT INTO vulnerability (
					id, summary, description, kev_date_added, kev_due_date, kev_ransomware, updated_at, description_source
				) VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, NOW(), CASE WHEN $3 <> '' THEN 'kev' END)
				ON CONFLICT (id) DO UPDATE SET
					kev_date_added = EXCLUDED.kev_date_added,
					kev_due_date = EXCLUDED.kev_due_date,
					kev_ransomware = EXCLUDED.kev_ransomware,
					summary = COALESCE(vulnerability.summary, EXCLUDED.summary),
					`+textRule.set("description_source", "description")+`,
					updated_at = NOW()
			`, cve, v.VulnerabilityName, v.ShortDescription, dateAdded, dueDate, ransomware, textOrder)
		}

		br := s.pool.SendBatch(ctx, batch)
		for j := 0; j < batch.Len(); j++ {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				s.recordFeedError(ctx, "cisa_kev", err)
				return count, fmt.Errorf("enrich: executing KEV batch: %w", err)
			}
			count++
		}
		if err := br.Close(); err != nil {
			s.recordFeedError(ctx, "cisa_kev", err)
			return count, fmt.Errorf("enrich: closing KEV batch: %w", err)
		}
	}

	if err := s.dropFromKEV(ctx, listed); err != nil {
		s.recordFeedError(ctx, "cisa_kev", err)
		return count, err
	}
	if err := s.recordFeedSuccess(ctx, "cisa_kev", int64(count)); err != nil {
		return count, err
	}

	return count, nil
}

// errNoRecords is a file that could be read and holds nothing: an error page, a wrong address, a changed layout. It is no
// sync that ended well, and it must not take the place of what the last good file said (D257).
var errNoRecords = errors.New("the file holds no record; what an earlier one said is kept")

// dropFromKEV takes the mark off the vulnerabilities that the catalogue no longer lists: CISA removes one now and then, and
// it would count as exploited for ever. A catalogue that would take off more than a tenth is taken for one that was cut
// short, and takes off none.
func (s *FeedSyncer) dropFromKEV(ctx context.Context, listed []string) error {
	var marked, gone int
	if err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE id <> ALL($1::text[])) FROM vulnerability WHERE kev_date_added IS NOT NULL`,
		listed).Scan(&marked, &gone); err != nil {
		return fmt.Errorf("enrich: reading what KEV no longer lists: %w", err)
	}
	if gone == 0 {
		return nil
	}
	if gone*10 > marked {
		slog.Warn("feeds: the KEV catalogue lacks too many of the entries known before; none was taken off", "known", marked, "missing", gone)
		return nil
	}
	if _, err := s.pool.Exec(ctx, `UPDATE vulnerability SET kev_date_added = NULL, kev_due_date = NULL, kev_ransomware = NULL, updated_at = NOW()
		WHERE kev_date_added IS NOT NULL AND id <> ALL($1::text[])`, listed); err != nil {
		return fmt.Errorf("enrich: taking off what KEV no longer lists: %w", err)
	}
	slog.Info("feeds: CISA took vulnerabilities off the KEV catalogue", "count", gone)
	return nil
}

// SyncEPSS ingests FIRST EPSS CSV scores (cve, epss, percentile) into global vulnerability table (D19).
//
// The file's first line names the day the scores are for: `#model_version:v2025.03.14,score_date:2025-11-17T12:55:00Z`.
// That day is stored as epss_date, not the day of the sync: a file that FIRST has not refreshed must not read as new.
// A date passed in wins; a file without the line is dated by the sync.
func (s *FeedSyncer) SyncEPSS(ctx context.Context, r io.Reader, epssDate ...time.Time) (int, error) {
	br := bufio.NewReader(r)
	date := time.Now().UTC()
	if first, err := br.Peek(1); err == nil && first[0] == '#' {
		line, _ := br.ReadString('\n')
		if d, ok := epssScoreDate(line); ok {
			date = d
		}
	}
	if len(epssDate) > 0 && !epssDate[0].IsZero() {
		date = epssDate[0]
	}
	reader := csv.NewReader(br)
	reader.Comment = '#'

	const batchSize = 5000
	count := 0

	for {
		batch := &pgx.Batch{}
		batchCount := 0

		for batchCount < batchSize {
			record, err := reader.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				s.recordFeedError(ctx, "first_epss", err)
				return count, fmt.Errorf("enrich: epss csv error: %w", err)
			}
			if len(record) < 3 {
				continue
			}

			cve := strings.ToUpper(strings.TrimSpace(record[0]))
			if strings.EqualFold(cve, "cve") || cve == "" {
				continue
			}

			epssScore, err1 := strconv.ParseFloat(strings.TrimSpace(record[1]), 64)
			percentile, err2 := strconv.ParseFloat(strings.TrimSpace(record[2]), 64)
			if err1 != nil || err2 != nil || math.IsNaN(epssScore) || math.IsInf(epssScore, 0) || math.IsNaN(percentile) || math.IsInf(percentile, 0) ||
				epssScore < 0 || epssScore > 1 || percentile < 0 || percentile > 1 {
				continue
			}

			batch.Queue(`
				INSERT INTO vulnerability (
					id, epss_score, epss_percentile, epss_date, updated_at
				) VALUES ($1, $2, $3, $4, NOW())
				ON CONFLICT (id) DO UPDATE SET
					epss_score = EXCLUDED.epss_score,
					epss_percentile = EXCLUDED.epss_percentile,
					epss_date = EXCLUDED.epss_date,
					updated_at = NOW()
				-- FIRST publishes once a day and the feed is read every few hours: the same file writes nothing
				WHERE (vulnerability.epss_score, vulnerability.epss_percentile, vulnerability.epss_date)
				      IS DISTINCT FROM (EXCLUDED.epss_score, EXCLUDED.epss_percentile, EXCLUDED.epss_date)
			`, cve, epssScore, percentile, date)
			batchCount++
		}

		if batchCount == 0 {
			break
		}

		br := s.pool.SendBatch(ctx, batch)
		for j := 0; j < batch.Len(); j++ {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				s.recordFeedError(ctx, "first_epss", err)
				return count, fmt.Errorf("enrich: executing EPSS batch: %w", err)
			}
			count++
		}
		if err := br.Close(); err != nil {
			s.recordFeedError(ctx, "first_epss", err)
			return count, fmt.Errorf("enrich: closing EPSS batch: %w", err)
		}
	}

	if count == 0 {
		s.recordFeedError(ctx, "first_epss", errNoRecords)
		return 0, fmt.Errorf("enrich: EPSS: %w", errNoRecords)
	}
	if err := s.recordFeedSuccess(ctx, "first_epss", int64(count)); err != nil {
		return count, err
	}

	return count, nil
}

// epssScoreDate reads score_date from the comment line of an EPSS file.
func epssScoreDate(line string) (time.Time, bool) {
	const key = "score_date:"
	i := strings.Index(line, key)
	if i < 0 {
		return time.Time{}, false
	}
	v := strings.TrimSpace(line[i+len(key):])
	if j := strings.IndexAny(v, ", \t\r\n"); j >= 0 {
		v = v[:j]
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// SyncOSV ingests OSV JSON records into global vulnerability and vulnerability_alias tables (D19).
func (s *FeedSyncer) SyncOSV(ctx context.Context, r io.Reader) (int, error) {
	buffered := bufio.NewReader(r)

	// Peek at the first non-whitespace byte to check if it's an array or newline-delimited objects
	var firstByte byte
	for {
		b, err := buffered.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, nil
			}
			return 0, err
		}
		if b > ' ' { // not whitespace
			firstByte = b
			if err := buffered.UnreadByte(); err != nil {
				return 0, err
			}
			break
		}
	}

	var records []OSVRecord
	if firstByte == '[' {
		// JSON Array
		if err := json.NewDecoder(buffered).Decode(&records); err != nil {
			s.recordFeedError(ctx, "osv", err)
			return 0, fmt.Errorf("enrich: parsing OSV array: %w", err)
		}
	} else {
		// Newline-delimited JSON or single JSON object
		dec := json.NewDecoder(buffered)
		for dec.More() {
			var rec OSVRecord
			if err := dec.Decode(&rec); err != nil {
				s.recordFeedError(ctx, "osv", err)
				return 0, fmt.Errorf("enrich: parsing OSV stream: %w", err)
			}
			records = append(records, rec)
		}
	}

	count := 0
	const batchSize = 1000
	for i := 0; i < len(records); i += batchSize {
		chunk := records[i:min(i+batchSize, len(records))]
		if err := s.writeOSVChunk(ctx, chunk, osvWrite{source: SourceOSV}); err != nil {
			s.recordFeedError(ctx, "osv", err)
			return count, err
		}
		count += len(chunk)
	}

	if err := s.recordFeedSuccess(ctx, "osv", int64(count)); err != nil {
		return count, err
	}

	return count, nil
}

// GetFeedState retrieves the current sync state of a feed.
func (s *FeedSyncer) GetFeedState(ctx context.Context, feed string) (*FeedState, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT feed, cursor, last_sync, records, status, error
		FROM feed_state WHERE feed = $1`, feed)

	var st FeedState
	err := row.Scan(&st.Feed, &st.Cursor, &st.LastSync, &st.Records, &st.Status, &st.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		return &FeedState{Feed: feed, Status: "idle"}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("enrich: reading feed state: %w", err)
	}
	return &st, nil
}

// ListFeedStates returns the status of all tracked threat feeds.
func (s *FeedSyncer) ListFeedStates(ctx context.Context) ([]FeedState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT feed, cursor, last_sync, records, status, error
		FROM feed_state ORDER BY feed ASC`)
	if err != nil {
		return nil, fmt.Errorf("enrich: listing feed states: %w", err)
	}
	defer rows.Close()

	var states []FeedState
	for rows.Next() {
		var st FeedState
		if err := rows.Scan(&st.Feed, &st.Cursor, &st.LastSync, &st.Records, &st.Status, &st.Error); err != nil {
			return nil, err
		}
		states = append(states, st)
	}
	return states, rows.Err()
}

// stateCtx is the context a write of a feed's state runs under: it outlives the step that ended it. A step that ran out of time has a
// cancelled context, and an error written with it is lost, which left the feed "syncing" and then "not synced yet" (docs/34 item 21, F2).
func stateCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
}

// feedEndedWell is what a sync that ended well sets, whatever feed it was. first_sync is set once: a feed that had synced
// before the column was there keeps it empty, because when its data arrived is not known.
const feedEndedWell = `
			status = 'success',
			error = NULL,
			first_sync = COALESCE(feed_state.first_sync, CASE WHEN feed_state.last_sync IS NULL THEN NOW() END),
			last_sync = NOW(),
			finished_at = NOW(),
			queue_position = NULL,
			duration_ms = CASE WHEN feed_state.started_at IS NULL THEN feed_state.duration_ms
			                   ELSE (EXTRACT(EPOCH FROM NOW() - feed_state.started_at) * 1000)::bigint END`

func (s *FeedSyncer) recordFeedSuccess(ctx context.Context, feed string, records int64) error {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	s.note(FeedResult{Feed: feed, Records: records})
	_, err := s.pool.Exec(ctx, `
		INSERT INTO feed_state (feed, last_sync, records, status, error, first_sync, finished_at)
		VALUES ($1, NOW(), $2, 'success', NULL, NOW(), NOW())
		ON CONFLICT (feed) DO UPDATE SET
			records = EXCLUDED.records,`+feedEndedWell, feed, records)
	if err != nil {
		return fmt.Errorf("enrich: updating feed state success: %w", err)
	}
	return nil
}

func (s *FeedSyncer) recordFeedError(ctx context.Context, feed string, syncErr error) {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	s.note(FeedResult{Feed: feed, Err: syncErr})
	errMsg := domain.SanitizeFeedError(syncErr)
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO feed_state (feed, records, status, error, finished_at)
		VALUES ($1, 0, 'error', $2, NOW())
		ON CONFLICT (feed) DO UPDATE SET
			status = 'error',
			error = EXCLUDED.error,
			finished_at = NOW(),
			queue_position = NULL`, feed, errMsg)
}

// keepRecords says how many records are there although the sync failed: the parts that were read are kept.
func (s *FeedSyncer) keepRecords(ctx context.Context, feed string, n int64) {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `UPDATE feed_state SET records = GREATEST(records, $2) WHERE feed = $1`, feed, n)
}

// writeOSVChunk upserts up to a thousand OSV records, their aliases and their affected ranges, all of them or none. The aliases
// and the ranges are written as sets: an archive of a distribution has several ranges for each of 400,000 records.
func (s *FeedSyncer) writeOSVChunk(ctx context.Context, chunk []OSVRecord, w osvWrite) error {
	if w.source == "" {
		w.source = SourceOSV
	}
	textRule, textOrder := descriptionRule("$13::text", "$14::text[]"), s.order(domain.FieldDescription)
	scoreRule, scoreOrder := cvssRule("$13::text", "$15::text[]"), s.order(domain.FieldCVSS)
	textRule.many, scoreRule.many = true, true
	batch := &pgx.Batch{}
	aliasOf := map[string]string{}
	var ranges [][]any
	sourceIDs := make([]string, 0, len(chunk))
	var bare []string // the records that name no package
	for _, rec := range chunk {
		if strings.TrimSpace(rec.ID) != "" {
			sourceIDs = append(sourceIDs, strings.TrimSpace(rec.ID))
		}
	}
	// The ranges of a record are replaced as a whole: a version that was fixed, a package that was added, an advisory
	// that was withdrawn all change the rows, and a row that is no longer true must go.
	batch.Queue(`DELETE FROM vulnerability_affected WHERE source_id = ANY($1::text[])`, sourceIDs)

	for _, rec := range chunk {
		osvID := strings.TrimSpace(rec.ID)
		if osvID == "" {
			continue
		}
		pubTime, modTime := parseTime(rec.Published), parseTime(rec.Modified)

		affected := rec.Affected
		if len(affected) == 0 {
			affected = []byte("[]")
		}
		references := rec.References
		if len(references) == 0 {
			references = []byte("[]")
		}

		// D19/D11: the canonical id is a CVE when the record has one, else the OSV id itself. The ids that mean the same
		// vulnerability (the OSV id, GHSA, PYSEC, RUSTSEC...) become aliases of it, so KEV and EPSS (keyed by CVE) land
		// on the same row as the advisory. Another CVE of the same record is a different vulnerability: it is listed on
		// the row, but never made an alias, which would merge the findings of two CVEs.
		ids := identify(osvID, rec.Aliases, rec.Upstream)
		id, aliases, registerable := ids.canonical, ids.all, ids.registerable

		var payload any // full mode keeps the whole record, under the name of its feed
		if w.full && len(rec.raw) > 0 {
			payload = `{"` + w.source + `":` + string(rec.raw) + `}`
		}
		cvss, bestVector := osvCVSS(rec.Severity, "osv")
		cvssJSON, _ := json.Marshal(cvss)
		if cvss == nil {
			cvssJSON = []byte("[]")
		}
		var vector *string
		var score *float64
		if bestVector != "" {
			vector = &bestVector
			// OSV gives a vector and no score; FIRST's method computes it (D4, D174), so a vulnerability NVD has not
			// scored yet is not graded info by the matcher. A vector the calculator refuses leaves the score empty.
			if r, err := domain.ParseAndScoreCVSS(bestVector); err == nil {
				score = &r.Score
			}
		}

		if ids.distribution {
			batch.Queue(distributionUpsert, id, aliases, rec.Details, pubTime, modTime, string(cvssJSON), vector, score, payload, sourceDistribution)
		} else {
			batch.Queue(`
				INSERT INTO vulnerability (
					id, aliases, summary, description, published, modified, affected, "references", cvss, cvss_best_vector,
					source_payloads, cvss_best_score, updated_at, description_source, cvss_source
				) VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, $9::jsonb, $10, $11::jsonb, $12, NOW(),
					CASE WHEN $4 <> '' THEN $13::text END, CASE WHEN $10::text IS NOT NULL THEN $13::text END)
				ON CONFLICT (id) DO UPDATE SET
					-- several advisories (GHSA, PYSEC, GO...) name the same CVE: the row lists all their ids
					aliases = ARRAY(SELECT DISTINCT a FROM unnest(vulnerability.aliases || EXCLUDED.aliases) AS a ORDER BY a),
					summary = COALESCE(EXCLUDED.summary, vulnerability.summary),
					`+textRule.set("description_source", "description")+`,
					published = COALESCE(EXCLUDED.published, vulnerability.published),
					modified = COALESCE(EXCLUDED.modified, vulnerability.modified),
					affected = COALESCE(EXCLUDED.affected, vulnerability.affected),
					"references" = COALESCE(EXCLUDED."references", vulnerability."references"),
					`+scoreRule.set("cvss_source", "cvss", "cvss_best_vector", "cvss_best_score")+`,
					source_payloads = CASE WHEN EXCLUDED.source_payloads IS NULL THEN vulnerability.source_payloads
					                       ELSE COALESCE(vulnerability.source_payloads, '{}'::jsonb) || EXCLUDED.source_payloads END,
					updated_at = NOW()
			`, id, aliases, rec.Summary, rec.Details, pubTime, modTime, affected, references, string(cvssJSON), vector, payload, score, advisorySource(w.source, osvID), textOrder, scoreOrder)
		}

		for _, alias := range registerable {
			aliasOf[alias] = id // of two records that name the same alias the last one counts
		}

		withdrawn := parseWithdrawn(rec.Withdrawn)
		rows := affectedRows(rec.Affected, ids.about)
		if len(rows) == 0 {
			bare = append(bare, osvID)
		}
		for _, r := range rows {
			ranges = append(ranges, []any{id, osvID, r.Ecosystem, r.Name, r.NameNormalised, nullable(r.PurlBase), r.RangeType,
				nullable(r.Introduced), nullable(r.Fixed), nullable(r.LastAffected), nullable(r.Limit), nonNilStrings(r.Versions), withdrawn, r.CVEs})
		}
	}
	if len(aliasOf) > 0 {
		aliases := slices.Sorted(maps.Keys(aliasOf))
		of := make([]string, len(aliases))
		for i, a := range aliases {
			of[i] = aliasOf[a]
		}
		batch.Queue(`
			INSERT INTO vulnerability_alias (alias, vulnerability_id, source)
			SELECT a, v, $3 FROM unnest($1::text[], $2::text[]) AS n(a, v)
			ON CONFLICT (alias) DO UPDATE SET vulnerability_id = EXCLUDED.vulnerability_id, source = EXCLUDED.source
			WHERE (vulnerability_alias.source IS NULL OR vulnerability_alias.source = EXCLUDED.source)
			  AND (vulnerability_alias.vulnerability_id, vulnerability_alias.source) IS DISTINCT FROM (EXCLUDED.vulnerability_id, EXCLUDED.source)`,
			aliases, of, w.source)
	}
	if len(bare) > 0 {
		// No range says that such a record was written, and its id can be known from another one that lists it (D294).
		slices.Sort(bare)
		batch.Queue(`INSERT INTO advisory_receipt (source, advisory_id) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, w.source, slices.Compact(bare))
	}

	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return fmt.Errorf("enrich: executing OSV batch: %w", err)
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vulnerability_affected"}, affectedColumns, pgx.CopyFromRows(ranges)); err != nil {
			return fmt.Errorf("enrich: writing the affected ranges: %w", err)
		}
		return nil
	})
}

// affectedColumns are the columns of a row of vulnerability_affected, in the order writeOSVChunk fills them.
var affectedColumns = []string{"vulnerability_id", "source_id", "ecosystem", "package_name", "package_name_normalised", "purl_base",
	"range_type", "introduced", "fixed", "last_affected", "limit", "versions", "withdrawn", "cves"}

func nullable(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func parseTime(v string) *time.Time {
	if v == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return &t
	}
	return nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// sourceDistribution is the source of a text or a score that only a distribution's advisory gave. It is in no order of
// sources, so any of them replaces it.
const sourceDistribution = "distribution"

// distributionUpsert writes the vulnerability that a distribution's advisory is about. The advisory says which builds of
// the distribution are affected; what it says of the vulnerability itself is a copy, so it fills what nobody else stated
// and changes nothing else.
//
// Some distributions publish an advisory for each package that a CVE is in, thousands for one CVE. The row lists the first
// hundred of their ids (vulnerability_alias has them all), and is not written when the advisory has nothing for it:
// writing the whole list again for each advisory made the time of an archive grow with its square (D257).
const distributionUpsert = `
	INSERT INTO vulnerability (id, aliases, description, published, modified, cvss, cvss_best_vector, cvss_best_score, source_payloads, updated_at,
		description_source, cvss_source)
	VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6::jsonb, $7, $8, $9::jsonb, NOW(),
		CASE WHEN $3 <> '' THEN $10::text END, CASE WHEN $7::text IS NOT NULL THEN $10::text END)
	ON CONFLICT (id) DO UPDATE SET
		aliases = CASE WHEN cardinality(vulnerability.aliases) >= 100 THEN vulnerability.aliases
		               ELSE ARRAY(SELECT DISTINCT a FROM unnest(vulnerability.aliases || EXCLUDED.aliases) AS a ORDER BY a) END,
		description = COALESCE(vulnerability.description, EXCLUDED.description),
		description_source = CASE WHEN vulnerability.description IS NULL THEN EXCLUDED.description_source ELSE vulnerability.description_source END,
		published = COALESCE(vulnerability.published, EXCLUDED.published),
		modified = COALESCE(vulnerability.modified, EXCLUDED.modified),
		cvss = CASE WHEN vulnerability.cvss_best_vector IS NULL AND vulnerability.cvss_best_score IS NULL THEN EXCLUDED.cvss ELSE vulnerability.cvss END,
		cvss_source = CASE WHEN vulnerability.cvss_best_vector IS NULL AND vulnerability.cvss_best_score IS NULL THEN EXCLUDED.cvss_source ELSE vulnerability.cvss_source END,
		cvss_best_vector = CASE WHEN vulnerability.cvss_best_vector IS NULL AND vulnerability.cvss_best_score IS NULL THEN EXCLUDED.cvss_best_vector ELSE vulnerability.cvss_best_vector END,
		cvss_best_score = CASE WHEN vulnerability.cvss_best_vector IS NULL AND vulnerability.cvss_best_score IS NULL THEN EXCLUDED.cvss_best_score ELSE vulnerability.cvss_best_score END,
		source_payloads = CASE WHEN EXCLUDED.source_payloads IS NULL THEN vulnerability.source_payloads
		                       ELSE COALESCE(vulnerability.source_payloads, '{}'::jsonb) || EXCLUDED.source_payloads END,
		updated_at = NOW()
	WHERE (cardinality(vulnerability.aliases) < 100 AND NOT EXCLUDED.aliases <@ vulnerability.aliases)
	   OR (vulnerability.description IS NULL AND EXCLUDED.description IS NOT NULL)
	   OR (vulnerability.published IS NULL AND EXCLUDED.published IS NOT NULL)
	   OR (vulnerability.modified IS NULL AND EXCLUDED.modified IS NOT NULL)
	   OR (vulnerability.cvss_best_vector IS NULL AND vulnerability.cvss_best_score IS NULL AND EXCLUDED.cvss_best_vector IS NOT NULL)
	   OR EXCLUDED.source_payloads IS NOT NULL`

// vulnIDs is how an OSV record is named here (canonicalVulnID).
type vulnIDs struct {
	canonical         string
	all, registerable []string
	// distribution: the record is a distribution's advisory about the one CVE that is the canonical id.
	distribution bool
	// about are the CVEs that a distribution's advisory names, sorted; nil for any other record.
	about []string
}

// identify names an OSV record. A distribution's advisory has no aliases: it names the vulnerabilities it is about in
// `upstream` (OSV schema; D215). DEBIAN-CVE-2024-1 is about one CVE and takes its name, so KEV, EPSS and the score of
// the CVE reach its findings. RHSA-2024:1 may be about several: it keeps its own id and lists them, and the matcher's
// query gives one advisory for each (FindCandidatesByPurlBase).
func identify(osvID string, aliases, upstream []string) vulnIDs {
	isCVE := func(id string) bool { return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(id)), "CVE-") }
	var about []string
	if !isCVE(osvID) && !slices.ContainsFunc(aliases, isCVE) {
		for _, u := range upstream {
			if isCVE(u) {
				about = append(about, strings.ToUpper(strings.TrimSpace(u)))
			}
		}
		slices.Sort(about)
		about = slices.Compact(about)
	}
	if len(about) == 1 {
		canon, all, registerable := canonicalVulnID(osvID, append(slices.Clone(aliases), about[0]))
		return vulnIDs{canonical: canon, all: all, registerable: registerable, distribution: true, about: about}
	}
	canon, all, registerable := canonicalVulnID(osvID, aliases)
	return vulnIDs{canonical: canon, all: append(all, about...), registerable: registerable, about: about}
}

// canonicalVulnID picks the canonical id for an OSV record (docs/03, D11, docs/33 section 5.1).
//
// It returns the canonical id, every other identifier of the record (for vulnerability.aliases, which only lists), and
// the identifiers to register in vulnerability_alias, which makes them mean the canonical id. The canonical id is a
// CVE when the record names one; when it names several, the smallest, so the answer does not depend on the order the
// source listed them in. The other CVEs are listed but not registered: they are other vulnerabilities, and an alias
// would make the findings of two CVEs one. With no CVE the canonical id is the OSV id.
func canonicalVulnID(osvID string, aliases []string) (canon string, all, registerable []string) {
	canon = osvID
	var cves []string
	for _, a := range aliases {
		if a = strings.ToUpper(strings.TrimSpace(a)); strings.HasPrefix(a, "CVE-") {
			cves = append(cves, a)
		}
	}
	if len(cves) > 0 {
		sort.Strings(cves)
		canon = cves[0]
	}
	all, registerable = []string{}, []string{}
	seen := map[string]bool{canon: true}
	for _, a := range append([]string{osvID}, aliases...) {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] || seen[strings.ToUpper(a)] {
			continue
		}
		seen[a] = true
		all = append(all, a)
		if !strings.HasPrefix(strings.ToUpper(a), "CVE-") {
			registerable = append(registerable, a)
		}
	}
	return canon, all, registerable
}
