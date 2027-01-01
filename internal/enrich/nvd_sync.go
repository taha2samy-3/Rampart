package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// NVD sync (docs/01 D3, D14; D86). The NVD CVE API 2.0 is paged (at most 2,000 records a page) and rate-limited:
// 5 requests in a rolling 30 seconds without an API key, 50 with one, and NIST asks clients to sleep between
// requests. The first sync reads every CVE; later syncs ask only for what changed since the last success
// (lastModStartDate/lastModEndDate, at most 120 days apart; a longer gap falls back to a full read).
//
// What it writes, into the global vulnerability table (D19, as the system role): the English description when
// none is stored, the CWEs, every CVSS metric as {version, vector, score, source}, and the best score and vector
// (4.0, else 3.1, else 3.0). KEV and EPSS columns are never touched. Detection is not NVD's job: findings still
// come from the scanners and the analyzers (D39, D143).

const (
	DefaultNVDURL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdPageSize     = 2000
	nvdMaxRangeDays = 120
	maxNVDPageBytes = 64 << 20
	nvdDelayNoKey   = 6 * time.Second        // 5 requests per 30 s
	nvdDelayWithKey = 700 * time.Millisecond // 50 requests per 30 s
)

type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V40 []nvdMetric `json:"cvssMetricV40"`
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			Affected []nvdAffectedBlock `json:"affected"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdAffectedBlock struct {
	AffectedData []struct {
		Vendor   string `json:"vendor"`
		Product  string `json:"product"`
		Versions []struct {
			Version         string `json:"version"`
			LessThan        string `json:"lessThan"`
			LessThanOrEqual string `json:"lessThanOrEqual"`
			VersionType     string `json:"versionType"`
			Status          string `json:"status"`
		} `json:"versions"`
	} `json:"affectedData"`
}

var nvdVendorEcosystem = map[string]string{
	"npm":       "npm",
	"pypi":      "PyPI",
	"go":        "Go",
	"golang":    "Go",
	"maven":     "Maven",
	"crates.io": "crates.io",
	"cargo":     "crates.io",
	"nuget":     "NuGet",
	"packagist": "Packagist",
	"composer":  "Packagist",
	"rubygems":  "RubyGems",
	"gem":       "RubyGems",
}

// nvdAffectedRows turns NVD 2.0 cve.affected[].affectedData[] entries into vulnerability_affected rows.
// Only exact known non-distro ecosystems are stored, so upstream CNA ranges never collide with distro backports.
func nvdAffectedRows(blocks []nvdAffectedBlock) []affectedRow {
	var rows []affectedRow
	seen := map[string]bool{}
	for _, b := range blocks {
		for _, ad := range b.AffectedData {
			eco, ok := nvdVendorEcosystem[strings.ToLower(strings.TrimSpace(ad.Vendor))]
			name := strings.TrimSpace(ad.Product)
			if !ok || name == "" {
				continue
			}
			base := PurlBaseOf(eco, name, "")
			if base == "" {
				continue
			}
			norm := NormalisePackageName(eco, name)
			for _, ver := range ad.Versions {
				if !strings.EqualFold(strings.TrimSpace(ver.Status), "affected") {
					continue
				}
				intro := strings.TrimSpace(ver.Version)
				if intro == "" {
					intro = "0"
				}
				fixed := strings.TrimSpace(ver.LessThan)
				last := strings.TrimSpace(ver.LessThanOrEqual)
				if fixed == "*" {
					fixed = ""
				}
				if last == "*" {
					last = ""
				}
				// Skip entries with no actionable upper bound.
				if fixed == "" && last == "" {
					continue
				}
				if fixed != "" {
					last = ""
				}
				rt := rangeEcosystem
				if strings.EqualFold(strings.TrimSpace(ver.VersionType), "semver") {
					rt = rangeSemver
				}
				key := strings.Join([]string{eco, name, rt, intro, fixed, last}, "\x01")
				if seen[key] {
					continue
				}
				seen[key] = true
				rows = append(rows, affectedRow{
					Ecosystem:      eco,
					Name:           name,
					NameNormalised: norm,
					PurlBase:       base,
					RangeType:      rt,
					Introduced:     intro,
					Fixed:          fixed,
					LastAffected:   last,
				})
			}
		}
	}
	return rows
}

type nvdMetric struct {
	Source   string `json:"source"`
	Type     string `json:"type"` // Primary | Secondary
	CvssData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
	} `json:"cvssData"`
}

type cvssEntry struct {
	Version string  `json:"version"`
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	Source  string  `json:"source"`
}

// syncNVD reads the NVD from the cursor (the last successful sync) to now and writes each page in one batch. It returns how
// many records it wrote, and how many the NVD holds (0: it did not say). A later sync writes only what changed, 36 records
// one day, and that is not how many there are (D257).
func (s *FeedSyncer) syncNVD(ctx context.Context, cfg FeedConfig) (total, held int, err error) {
	since, _ := s.lastSuccess(ctx, "nvd")
	now := time.Now().UTC()
	full := since.IsZero() || now.Sub(since) > nvdMaxRangeDays*24*time.Hour
	delay := cfg.NVDPageDelay
	if delay == 0 {
		delay = nvdDelayNoKey
		if cfg.NVDAPIKey != "" {
			delay = nvdDelayWithKey
		}
	}
	start := 0
	for {
		q := url.Values{}
		q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		q.Set("startIndex", strconv.Itoa(start))
		if !full {
			q.Set("lastModStartDate", since.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z"))
			q.Set("lastModEndDate", now.Format("2006-01-02T15:04:05.000Z"))
		}
		page, err := s.fetchNVDPage(ctx, cfg, cfg.NVDURL+"?"+q.Encode())
		if err != nil {
			return total, 0, err
		}
		n, err := s.writeNVDPage(ctx, page)
		total += n
		if err != nil {
			return total, 0, err
		}
		start += page.ResultsPerPage
		moved(ctx, func(p *domain.FeedProgress) {
			p.Records, p.Total = int64(min(start, page.TotalResults)), int64(page.TotalResults)
		})
		if page.ResultsPerPage == 0 || start >= page.TotalResults {
			held = page.TotalResults
			break
		}
		if err := pause(ctx, delay); err != nil {
			return total, 0, err
		}
	}
	if full {
		if held == 0 {
			return 0, 0, errNoRecords // with a cursor stored, the NVD would never be read in full
		}
		return total, held, nil
	}
	if err := pause(ctx, delay); err != nil {
		return total, 0, nil // everything that changed is written; only the count is missing
	}
	page, err := s.fetchNVDPage(ctx, cfg, cfg.NVDURL+"?resultsPerPage=1&startIndex=0")
	if err != nil {
		slog.Warn("feeds: the NVD did not say how many records it holds; the page keeps the number it had", "err", err)
		return total, 0, nil
	}
	return total, page.TotalResults, nil
}

// pause waits, or returns the error of ctx when that ends first.
func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// nvdMaxAttempts is how many times one page is asked for when NIST answers that the client is too fast.
const nvdMaxAttempts = 4

// fetchNVDPage asks for one page. NIST answers 429 when the client is over its limit (and, with 403, when it was
// told to slow down), and 503 when it is busy; each is waited out for the time the server names in Retry-After, or
// 30 seconds, the length of NIST's window, doubled each time, and then asked again. A page that fails otherwise, or
// after the last attempt, fails the sync, and the cursor stays where it was.
func (s *FeedSyncer) fetchNVDPage(ctx context.Context, cfg FeedConfig, u string) (*nvdPage, error) {
	base := cfg.NVDRetryBase
	if base <= 0 {
		base = 30 * time.Second
	}
	var lastStatus int
	for attempt := 0; attempt < nvdMaxAttempts; attempt++ {
		page, status, wait, err := s.fetchNVDPageOnce(ctx, cfg, u, base<<attempt)
		if err != nil {
			return nil, err
		}
		if page != nil {
			return page, nil
		}
		lastStatus = status
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil, fmt.Errorf("GET %s: NVD still answered %d after %d attempts (rate limit); the next round asks again from the same point", redact(cfg.NVDURL), lastStatus, nvdMaxAttempts)
}

// fetchNVDPageOnce makes one request. It returns the page, or, for an answer worth waiting out (429, 403, 503), the
// status and how long to wait; any other failure is an error.
func (s *FeedSyncer) fetchNVDPageOnce(ctx context.Context, cfg FeedConfig, u string, defaultWait time.Duration) (page *nvdPage, status int, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, 0, err
	}
	req.Header.Set("User-Agent", "rampart-feed-sync")
	if cfg.NVDAPIKey != "" {
		req.Header.Set("apiKey", cfg.NVDAPIKey)
	}
	res, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests, http.StatusForbidden, http.StatusServiceUnavailable:
		return nil, res.StatusCode, retryAfter(res.Header.Get("Retry-After"), defaultWait), nil
	default:
		return nil, res.StatusCode, 0, fmt.Errorf("GET %s: status %d", redact(cfg.NVDURL), res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxNVDPageBytes+1))
	if err != nil {
		return nil, 0, 0, err
	}
	if int64(len(body)) > maxNVDPageBytes {
		return nil, 0, 0, fmt.Errorf("nvd page larger than the %d byte limit; refused, not cut", maxNVDPageBytes)
	}
	var p nvdPage
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, 0, 0, fmt.Errorf("nvd page: %w", err)
	}
	return &p, http.StatusOK, 0, nil
}

// maxRetryAfter caps what a server can make the sync wait for in one step.
const maxRetryAfter = 5 * time.Minute

// retryAfter reads a Retry-After header: seconds, or an HTTP date. An absent or unreadable one gives def. The wait
// is never longer than maxRetryAfter.
func retryAfter(h string, def time.Duration) time.Duration {
	h = strings.TrimSpace(h)
	d := def
	if secs, err := strconv.Atoi(h); err == nil && secs >= 0 {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(h); err == nil {
		d = time.Until(t)
	}
	if d < 0 {
		d = 0
	}
	if d > maxRetryAfter {
		d = maxRetryAfter
	}
	return d
}

func (s *FeedSyncer) writeNVDPage(ctx context.Context, page *nvdPage) (int, error) {
	textRule, textOrder := descriptionRule("'nvd'", "$9::text[]"), s.order(domain.FieldDescription)
	scoreRule, scoreOrder := cvssRule("'nvd'", "$10::text[]"), s.order(domain.FieldCVSS)
	cweRule, cweOrder := cweRule("'nvd'", "$11::text[]"), s.order(domain.FieldCWE)
	batch := &pgx.Batch{}
	var nvdSourceIDs []string
	var ranges [][]any
	for _, v := range page.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVE.ID))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		srcID := "nvd:" + id
		nvdSourceIDs = append(nvdSourceIDs, srcID)
		for _, r := range nvdAffectedRows(v.CVE.Affected) {
			ranges = append(ranges, []any{id, srcID, r.Ecosystem, r.Name, r.NameNormalised, nullable(r.PurlBase),
				r.RangeType, nullable(r.Introduced), nullable(r.Fixed), nullable(r.LastAffected), nullable(r.Limit),
				nonNilStrings(r.Versions), nil, nil})
		}
		desc := ""
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		var cwes []int
		for _, w := range v.CVE.Weaknesses {
			for _, d := range w.Description {
				if n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(d.Value), "CWE-")); err == nil && strings.HasPrefix(strings.ToUpper(d.Value), "CWE-") {
					cwes = appendUniqueInt(cwes, n)
				}
			}
		}
		// Every metric is kept. The best one is NVD's primary score in the newest version (4.0, then 3.1, then 3.0);
		// only when no version has a primary score does a secondary one (a CNA's) stand in.
		var all []cvssEntry
		var best *cvssEntry
		sets := [][]nvdMetric{v.CVE.Metrics.V40, v.CVE.Metrics.V31, v.CVE.Metrics.V30}
		for _, set := range sets {
			for _, m := range set {
				all = append(all, cvssEntry{Version: m.CvssData.Version, Vector: m.CvssData.VectorString, Score: m.CvssData.BaseScore, Source: "nvd:" + m.Source})
			}
		}
		for _, wantPrimary := range []bool{true, false} {
			for _, set := range sets {
				for _, m := range set {
					if best == nil && (m.Type == "Primary") == wantPrimary {
						best = &cvssEntry{Version: m.CvssData.Version, Vector: m.CvssData.VectorString, Score: m.CvssData.BaseScore}
					}
				}
			}
		}
		cvssJSON, _ := json.Marshal(all)
		if all == nil {
			cvssJSON = []byte("[]")
		}
		var bestScore *float64
		var bestVector *string
		if best != nil {
			bestScore, bestVector = &best.Score, &best.Vector
		}
		if cwes == nil {
			cwes = []int{}
		}
		var published, modified *time.Time
		if t, err := time.Parse("2006-01-02T15:04:05.000", v.CVE.Published); err == nil {
			published = &t
		}
		if t, err := time.Parse("2006-01-02T15:04:05.000", v.CVE.LastModified); err == nil {
			modified = &t
		}
		batch.Queue(`
			INSERT INTO vulnerability (id, description, cwes, cvss, cvss_best_score, cvss_best_vector, published, modified, updated_at,
				description_source, cwes_source, cvss_source)
			VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, $5, $6, $7, $8, NOW(),
				CASE WHEN $2 <> '' THEN 'nvd' END, CASE WHEN cardinality($3::int[]) > 0 THEN 'nvd' END, CASE WHEN $6::text IS NOT NULL THEN 'nvd' END)
			ON CONFLICT (id) DO UPDATE SET
				`+textRule.set("description_source", "description")+`,
				`+cweRule.set("cwes_source", "cwes")+`,
				`+scoreRule.set("cvss_source", "cvss", "cvss_best_score", "cvss_best_vector")+`,
				published        = COALESCE(EXCLUDED.published, vulnerability.published),
				modified         = EXCLUDED.modified,
				updated_at       = NOW()`,
			id, desc, cwes, cvssJSON, bestScore, bestVector, published, modified, textOrder, scoreOrder, cweOrder)
	}
	if batch.Len() == 0 {
		return 0, nil
	}
	written := batch.Len()
	// Replace NVD's own affected rows atomically with the CVE upsert so withdrawn/changed ranges never linger.
	batch.Queue(`DELETE FROM vulnerability_affected WHERE source_id = ANY($1::text[])`, nvdSourceIDs)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		br := tx.SendBatch(ctx, batch)
		for i := 0; i < batch.Len(); i++ {
			if _, err := br.Exec(); err != nil {
				_ = br.Close()
				return fmt.Errorf("enrich: writing NVD batch: %w", err)
			}
		}
		if err := br.Close(); err != nil {
			return fmt.Errorf("enrich: closing NVD batch: %w", err)
		}
		if len(ranges) > 0 {
			if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vulnerability_affected"}, affectedColumns, pgx.CopyFromRows(ranges)); err != nil {
				return fmt.Errorf("enrich: writing NVD affected ranges: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return written, nil
}

func appendUniqueInt(xs []int, n int) []int {
	for _, x := range xs {
		if x == n {
			return xs
		}
	}
	return append(xs, n)
}

// lastSuccess reads the NVD cursor: the start time of the last sync that completed. A failed sync leaves it, so
// the next one asks again from the same point.
func (s *FeedSyncer) lastSuccess(ctx context.Context, feed string) (time.Time, error) {
	st, err := s.GetFeedState(ctx, feed)
	if err != nil || st == nil || st.Cursor == nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, *st.Cursor)
}

// recordNVDSuccess stores how many records the NVD holds (0: not known, and the number stays) and the cursor for the next
// incremental sync. written is what this sync wrote, for the metrics.
func (s *FeedSyncer) recordNVDSuccess(ctx context.Context, startedAt time.Time, written, held int64) error {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	s.note(FeedResult{Feed: "nvd", Records: written, Held: held})
	_, err := s.pool.Exec(ctx, `
		INSERT INTO feed_state (feed, cursor, last_sync, records, status, error, first_sync, finished_at)
		VALUES ('nvd', $1, NOW(), $2, 'success', NULL, NOW(), NOW())
		ON CONFLICT (feed) DO UPDATE SET cursor = EXCLUDED.cursor, records = COALESCE(NULLIF(EXCLUDED.records, 0), feed_state.records),`+feedEndedWell,
		startedAt.UTC().Format(time.RFC3339), held)
	return err
}
