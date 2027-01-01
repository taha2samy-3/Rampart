package sqlbuilder

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/query/grammar"
)

// Cursor represents the keyset pagination cursor (D16).
type Cursor struct {
	SortKey string `json:"sort_key"`
	SortVal string `json:"sort_val"`
	ID      string `json:"id"`
	Filter  string `json:"filter,omitempty"`
}

// Encode signs the cursor using HMAC-SHA256 and returns a URL-safe opaque string.
func (c *Cursor) Encode(secret []byte) string {
	raw, _ := json.Marshal(c)
	mac := hmac.New(sha256.New, secret)
	mac.Write(raw)
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + sig
}

// DecodeCursor validates and parses an HMAC-signed cursor token.
func DecodeCursor(token string, secret []byte) (*Cursor, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, errors.New("sqlbuilder: malformed cursor")
	}

	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("sqlbuilder: invalid cursor base64: %w", err)
	}

	sig, err := hex.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("sqlbuilder: invalid cursor signature: %w", err)
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(raw)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return nil, errors.New("sqlbuilder: cursor signature mismatch")
	}

	var cur Cursor
	if err := json.Unmarshal(raw, &cur); err != nil {
		return nil, fmt.Errorf("sqlbuilder: unmarshaling cursor: %w", err)
	}

	return &cur, nil
}

// idSpellings is how an id that no feed has told us about can be stored: as typed, in capitals (a CVE), and with GitHub's
// small letters after the prefix (normalize.CanonicalVulnID writes them so).
func idSpellings(id string) []string {
	upper := strings.ToUpper(id)
	out := []string{id, upper}
	if rest, ok := strings.CutPrefix(upper, "GHSA-"); ok {
		out = append(out, "GHSA-"+strings.ToLower(rest))
	}
	return out
}

// BuildFindingQuery generates parameterized SQL for finding search with keyset pagination (D16, D28).
func BuildFindingQuery(
	tenantID uuid.UUID,
	findingCols string,
	q *grammar.Query,
	sortKey string,
	limit int,
	cursor *Cursor,
) (string, []any, error) {
	if sortKey == "" {
		sortKey = "-score"
	}
	if limit <= 0 {
		limit = 50
	}

	var whereClauses []string
	var args []any
	paramIdx := 1

	// 1. Mandatory tenant isolation filter (RLS / D19)
	whereClauses = append(whereClauses, fmt.Sprintf("tenant_id = $%d", paramIdx))
	args = append(args, tenantID)
	paramIdx++

	// 2. Query grammar filters
	if q != nil {
		for _, term := range q.Terms {
			clause, termArgs, nextIdx := buildTermClause(term, paramIdx)
			if clause != "" {
				whereClauses = append(whereClauses, clause)
				args = append(args, termArgs...)
				paramIdx = nextIdx
			}
		}
	}

	// 3. Keyset cursor clause
	if cursor != nil && cursor.SortKey == sortKey && cursor.ID != "" {
		curClause, curArgs, _ := buildCursorClause(cursor, paramIdx)
		if curClause != "" {
			whereClauses = append(whereClauses, curClause)
			args = append(args, curArgs...)
		}
	}

	// 4. Order By clause
	orderClause := buildOrderByClause(sortKey)

	// 5. Limit (fetch limit + 1 to detect next page)
	fetchLimit := limit + 1
	limitClause := fmt.Sprintf("LIMIT %d", fetchLimit)

	sqlStr := fmt.Sprintf("SELECT %s FROM finding WHERE %s %s %s",
		findingCols,
		strings.Join(whereClauses, " AND "),
		orderClause,
		limitClause,
	)

	return sqlStr, args, nil
}

// CountLimit is where the total of a list stops counting. An exact count reads every match, so on millions of findings it takes
// longer than the page itself; beyond this the total is "at least" (D219).
const CountLimit = 10_000

// BuildCountQuery generates SQL for counting matches, up to one more than CountLimit.
func BuildCountQuery(tenantID uuid.UUID, q *grammar.Query) (string, []any) {
	var whereClauses []string
	var args []any
	paramIdx := 1

	whereClauses = append(whereClauses, fmt.Sprintf("tenant_id = $%d", paramIdx))
	args = append(args, tenantID)
	paramIdx++

	if q != nil {
		for _, term := range q.Terms {
			clause, termArgs, nextIdx := buildTermClause(term, paramIdx)
			if clause != "" {
				whereClauses = append(whereClauses, clause)
				args = append(args, termArgs...)
				paramIdx = nextIdx
			}
		}
	}

	sqlStr := fmt.Sprintf("SELECT COUNT(*) FROM (SELECT 1 FROM finding WHERE %s LIMIT %d) matches", strings.Join(whereClauses, " AND "), CountLimit+1)
	return sqlStr, args
}

func buildTermClause(term grammar.Term, startIdx int) (string, []any, int) {
	if term.Text != "" {
		// Full-text search
		idx := startIdx
		var clause string
		var termArgs []any
		if uid, err := uuid.Parse(term.Text); err == nil {
			clause = fmt.Sprintf("(id = $%d OR LOWER(title) LIKE $%d OR LOWER(description) LIKE $%d OR LOWER(rule_id) LIKE $%d OR LOWER(COALESCE(vulnerability_id, '')) LIKE $%d)", idx, idx+1, idx+1, idx+1, idx+1)
			pattern := "%" + likeEscape(strings.ToLower(term.Text)) + "%"
			termArgs = []any{uid, pattern}
			idx += 2
		} else {
			pattern := "%" + likeEscape(strings.ToLower(term.Text)) + "%"
			clause = fmt.Sprintf("(LOWER(title) LIKE $%d OR LOWER(description) LIKE $%d OR LOWER(rule_id) LIKE $%d OR LOWER(COALESCE(vulnerability_id, '')) LIKE $%d)", idx, idx, idx, idx)
			termArgs = []any{pattern}
			idx++
		}
		if term.Negated {
			clause = "NOT (" + clause + ")"
		}
		return clause, termArgs, idx
	}

	field := strings.ToLower(term.Field)
	var orClauses []string
	var args []any
	curIdx := startIdx

	switch field {
	case "id":
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("id = $%d", curIdx))
				args = append(args, uid)
				curIdx++
			}
		}
	case "is":
		for _, v := range term.Values {
			val := strings.ToLower(v.Raw)
			switch val {
			case "open":
				orClauses = append(orClauses, fmt.Sprintf("state IN ($%d, $%d, $%d)", curIdx, curIdx+1, curIdx+2))
				args = append(args, "open", "under_investigation", "affected")
				curIdx += 3
			case "closed":
				orClauses = append(orClauses, fmt.Sprintf("state IN ($%d, $%d, $%d, $%d)", curIdx, curIdx+1, curIdx+2, curIdx+3))
				args = append(args, "fixed", "not_affected", "false_positive", "risk_accepted")
				curIdx += 4
			case "fixed":
				orClauses = append(orClauses, fmt.Sprintf("state = $%d", curIdx))
				args = append(args, "fixed")
				curIdx++
			default:
				orClauses = append(orClauses, fmt.Sprintf("state = $%d", curIdx))
				args = append(args, val)
				curIdx++
			}
		}
	case "state":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("state = $%d", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "severity":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("severity = $%d", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "risk":
		for _, v := range term.Values {
			if v.Raw == "low" {
				orClauses = append(orClauses, fmt.Sprintf("coalesce(nullif(risk_band, ''), 'low') = $%d", curIdx))
			} else {
				orClauses = append(orClauses, fmt.Sprintf("risk_band = $%d", curIdx))
			}
			args = append(args, v.Raw)
			curIdx++
		}
	case "score":
		for _, v := range term.Values {
			if v.IsRange {
				val, err := strconv.Atoi(v.RangeVal)
				if err == nil {
					orClauses = append(orClauses, fmt.Sprintf("risk_score %s $%d", v.RangeOp, curIdx))
					args = append(args, val)
					curIdx++
				}
			} else {
				val, err := strconv.Atoi(v.Raw)
				if err == nil {
					orClauses = append(orClauses, fmt.Sprintf("risk_score = $%d", curIdx))
					args = append(args, val)
					curIdx++
				}
			}
		}
	case "category":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("category = $%d", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "scanner":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("(rule_scanner_family = $%[1]d OR EXISTS (SELECT 1 FROM occurrence o WHERE o.finding_id = finding.id AND o.scanner_family = $%[1]d))", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "rule":
		for _, v := range term.Values {
			if v.IsWildcard {
				orClauses = append(orClauses, fmt.Sprintf("rule_id ILIKE $%d", curIdx))
				args = append(args, likeEscape(v.Prefix)+"%")
				curIdx++
			} else {
				orClauses = append(orClauses, fmt.Sprintf("rule_id = $%d", curIdx))
				args = append(args, v.Raw)
				curIdx++
			}
		}
	case "cve":
		// docs/16 D19: the id or any alias of it (a GHSA finding matches its CVE and the other way round).
		for _, v := range term.Values {
			// Without case: a GHSA id is mixed case, and people type cve-… (D197).
			if v.IsWildcard {
				orClauses = append(orClauses, fmt.Sprintf(`(upper(vulnerability_id) LIKE $%[1]d
					OR vulnerability_id IN (SELECT vulnerability_id FROM vulnerability_alias WHERE upper(alias) LIKE $%[1]d)
					OR vulnerability_id IN (SELECT alias FROM vulnerability_alias WHERE upper(vulnerability_id) LIKE $%[1]d))`, curIdx))
				args = append(args, strings.ToUpper(likeEscape(v.Prefix))+"%")
			} else {
				// The ids are resolved first and compared with =. Row-level security lets a condition into an index of finding
				// only when its functions are leakproof: text = is, upper() is not (docs/16 D218).
				orClauses = append(orClauses, fmt.Sprintf(`vulnerability_id = ANY(ARRAY(
					SELECT unnest($%[2]d::text[])
					UNION SELECT id FROM vulnerability WHERE upper(id) = $%[1]d
					UNION SELECT vulnerability_id FROM vulnerability_alias WHERE upper(alias) = $%[1]d
					UNION SELECT alias FROM vulnerability_alias WHERE upper(vulnerability_id) = $%[1]d))`, curIdx, curIdx+1))
				args = append(args, strings.ToUpper(v.Raw), idSpellings(v.Raw))
				curIdx++
			}
			curIdx++
		}
	case "cwe":
		for _, v := range term.Values {
			val, err := strconv.Atoi(v.Raw)
			if err == nil {
				orClauses = append(orClauses, fmt.Sprintf("$%d = ANY(cwes)", curIdx))
				args = append(args, val)
				curIdx++
			}
		}
	case "app":
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("application_id = $%d", curIdx))
				args = append(args, uid)
				curIdx++
			} else {
				orClauses = append(orClauses, fmt.Sprintf("application_id IN (SELECT id FROM application WHERE slug = $%d OR name ILIKE $%d)", curIdx, curIdx+1))
				args = append(args, v.Raw, likeEscape(v.Raw))
				curIdx += 2
			}
		}
	case "asset":
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("asset_id = $%d", curIdx))
				args = append(args, uid)
				curIdx++
			} else {
				orClauses = append(orClauses, fmt.Sprintf("asset_id IN (SELECT id FROM asset WHERE key ILIKE $%d)", curIdx))
				args = append(args, likeEscape(v.Raw)+"%")
				curIdx++
			}
		}
	case "track":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("track = $%d", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "env":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("(environment_kind = $%d OR track = $%d)", curIdx, curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "path":
		for _, v := range term.Values {
			prefix := v.Raw
			if v.IsWildcard {
				prefix = v.Prefix
			}
			// The path is in the location: a code finding's file, or a package finding's manifest. The file_path
			// column is the legacy place, kept for rows that have it (as codeowners reads it).
			orClauses = append(orClauses, fmt.Sprintf("(location->'code'->>'file_path' ILIKE $%[1]d OR location->'package'->>'manifest_path' ILIKE $%[1]d OR file_path ILIKE $%[1]d)", curIdx))
			args = append(args, likeEscape(prefix)+"%")
			curIdx++
		}
	case "purl":
		for _, v := range term.Values {
			prefix := v.Raw
			if v.IsWildcard {
				prefix = v.Prefix
			}
			orClauses = append(orClauses, fmt.Sprintf("(purl_base ILIKE $%d OR location->'package'->>'purl_base' ILIKE $%d)", curIdx, curIdx))
			args = append(args, likeEscape(prefix)+"%")
			curIdx++
		}
	case "assettype":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("asset_id IN (SELECT id FROM asset WHERE type = $%d)", curIdx))
			args = append(args, strings.ToLower(v.Raw))
			curIdx++
		}
	case "owner":
		// owner:<e-mail>, owner:none for unassigned; owner:me is replaced by the caller's e-mail before the
		// query is built (D59).
		for _, v := range term.Values {
			if strings.EqualFold(v.Raw, "none") {
				orClauses = append(orClauses, "owner IS NULL")
				continue
			}
			if v.Raw == "\x00no-owner" {
				orClauses = append(orClauses, "FALSE")
				continue
			}
			orClauses = append(orClauses, fmt.Sprintf("owner = $%d", curIdx))
			args = append(args, strings.ToLower(v.Raw))
			curIdx++
		}
	case "team":
		// team:<name>, whatever the case; team:none for a finding no team has (D264).
		for _, v := range term.Values {
			if strings.EqualFold(v.Raw, "none") {
				orClauses = append(orClauses, "team IS NULL")
				continue
			}
			orClauses = append(orClauses, fmt.Sprintf("lower(team) = lower($%d)", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "hierarchy":
		for _, v := range term.Values {
			prefix := v.Raw
			if v.IsWildcard {
				prefix = v.Prefix
			}
			orClauses = append(orClauses, fmt.Sprintf("(hierarchy_path = $%d OR starts_with(hierarchy_path, $%d))", curIdx, curIdx+1)) // a path holds underscores: not LIKE
			args = append(args, prefix, prefix+".")
			curIdx += 2
		}
	case "decision": // the row of the SLA policy's table that holds (D239); none: no row does
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("coalesce(decision, 'none') = $%d", curIdx))
			args = append(args, strings.ToLower(v.Raw))
			curIdx++
		}
	case "tag":
		for _, v := range term.Values {
			orClauses = append(orClauses, fmt.Sprintf("$%d = ANY(tags)", curIdx))
			args = append(args, v.Raw)
			curIdx++
		}
	case "kev":
		for _, v := range term.Values {
			val := strings.EqualFold(v.Raw, "true") || v.Raw == "1"
			// Known-exploited status lives in the global vulnerability table (D19), not on the finding.
			orClauses = append(orClauses, fmt.Sprintf("(EXISTS (SELECT 1 FROM vulnerability v WHERE v.kev_date_added IS NOT NULL AND (v.id = UPPER(finding.vulnerability_id) OR v.id IN (SELECT a.vulnerability_id FROM vulnerability_alias a WHERE a.alias = finding.vulnerability_id)))) = $%d", curIdx))
			args = append(args, val)
			curIdx++
		}
	case "fix":
		for _, v := range term.Values {
			val := strings.EqualFold(v.Raw, "true") || v.Raw == "1"
			// The report's own word, as finding.fixed_version of an automation policy reads it. The column fix_available was never written (D263).
			orClauses = append(orClauses, fmt.Sprintf("(COALESCE(location->'package'->>'fixed_version', '') <> '') = $%d", curIdx))
			args = append(args, val)
			curIdx++
		}
	case "sla":
		for _, v := range term.Values {
			if strings.EqualFold(v.Raw, "breached") {
				orClauses = append(orClauses, "sla_due_date IS NOT NULL AND sla_due_date < NOW() AND sla_paused_at IS NULL AND state IN ('open', 'under_investigation', 'affected')")
			} else if strings.HasPrefix(v.Raw, "due:") {
				dStr := strings.TrimPrefix(v.Raw, "due:")
				if dur, err := parseDurationStr(dStr); err == nil {
					orClauses = append(orClauses, fmt.Sprintf("sla_due_date BETWEEN NOW() AND NOW() + $%d::interval AND sla_paused_at IS NULL AND state IN ('open', 'under_investigation', 'affected')", curIdx))
					args = append(args, fmt.Sprintf("%d seconds", int(dur.Seconds())))
					curIdx++
				}
			}
		}
	case "age":
		for _, v := range term.Values {
			op := ">"
			rawVal := v.Raw
			if v.IsRange {
				op = v.RangeOp
				rawVal = v.RangeVal
			}
			if dur, err := parseDurationStr(rawVal); err == nil {
				// age > 30d means first_seen < NOW() - 30d
				sqlOp := flipAgeOp(op)
				orClauses = append(orClauses, fmt.Sprintf("first_seen %s NOW() - $%d::interval", sqlOp, curIdx))
				args = append(args, fmt.Sprintf("%d seconds", int(dur.Seconds())))
				curIdx++
			}
		}
	case "seen":
		for _, v := range term.Values {
			op := ">"
			rawVal := v.Raw
			if v.IsRange {
				op = v.RangeOp
				rawVal = v.RangeVal
			}
			if dur, err := parseDurationStr(rawVal); err == nil {
				sqlOp := flipAgeOp(op)
				orClauses = append(orClauses, fmt.Sprintf("last_seen %s NOW() - $%d::interval", sqlOp, curIdx))
				args = append(args, fmt.Sprintf("%d seconds", int(dur.Seconds())))
				curIdx++
			}
		}
	case "source":
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("EXISTS (SELECT 1 FROM occurrence o WHERE o.finding_id = finding.id AND o.scan_source_id = $%d)", curIdx))
				args = append(args, uid)
				curIdx++
			} else {
				orClauses = append(orClauses, fmt.Sprintf("EXISTS (SELECT 1 FROM occurrence o WHERE o.finding_id = finding.id AND o.scanner_name = $%d)", curIdx))
				args = append(args, v.Raw)
				curIdx++
			}
		}
	case "acceptance": // the findings a risk acceptance names: those it holds, or would hold once approved (D231)
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("EXISTS (SELECT 1 FROM risk_acceptance_finding l WHERE l.finding_id = finding.id AND l.tenant_id = finding.tenant_id AND l.risk_acceptance_id = $%d)", curIdx))
				args = append(args, uid)
				curIdx++
			}
		}
	case "group": // the findings of a group or campaign (D240)
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("EXISTS (SELECT 1 FROM finding_group_member g WHERE g.finding_id = finding.id AND g.tenant_id = finding.tenant_id AND g.group_id = $%d)", curIdx))
				args = append(args, uid)
				curIdx++
			}
		}
	case "run":
		for _, v := range term.Values {
			if uid, err := uuid.Parse(v.Raw); err == nil {
				orClauses = append(orClauses, fmt.Sprintf("EXISTS (SELECT 1 FROM occurrence o WHERE o.finding_id = finding.id AND o.ingest_run_id = $%d)", curIdx))
				args = append(args, uid)
				curIdx++
			}
		}
	}

	if len(orClauses) == 0 {
		// A term none of whose values could be read (cwe:abc, score:high) matches nothing, never everything:
		// dropping it would widen the match (D59).
		if term.Negated {
			return "TRUE", nil, startIdx
		}
		return "FALSE", nil, startIdx
	}

	combined := strings.Join(orClauses, " OR ")
	if len(orClauses) > 1 {
		combined = "(" + combined + ")"
	}
	if term.Negated {
		combined = "NOT (" + combined + ")"
	}

	return combined, args, curIdx
}

func buildOrderByClause(sortKey string) string {
	switch sortKey {
	case "score":
		return "ORDER BY risk_score ASC, id ASC"
	case "-seen":
		return "ORDER BY last_seen DESC, id DESC"
	case "seen":
		return "ORDER BY last_seen ASC, id ASC"
	case "-age":
		return "ORDER BY first_seen DESC, id DESC"
	case "age":
		return "ORDER BY first_seen ASC, id ASC"
	case "severity":
		return "ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, id DESC"
	case "-score":
		fallthrough
	default:
		return "ORDER BY risk_score DESC, id DESC"
	}
}

// buildCursorClause compares the sort column and the id as one row, so a page starts at its place in an index on both. Written with
// OR, a page read the index from its start again (D219).
func buildCursorClause(cur *Cursor, startIdx int) (string, []any, int) {
	idVal, err := uuid.Parse(cur.ID)
	if err != nil {
		return "", nil, startIdx
	}

	idx := startIdx
	switch cur.SortKey {
	case "score":
		val, _ := strconv.Atoi(cur.SortVal)
		clause := fmt.Sprintf("(risk_score, id) > ($%d, $%d)", idx, idx+1)
		return clause, []any{val, idVal}, idx + 2
	case "-seen":
		tVal, _ := time.Parse(time.RFC3339Nano, cur.SortVal)
		clause := fmt.Sprintf("(last_seen, id) < ($%d, $%d)", idx, idx+1)
		return clause, []any{tVal, idVal}, idx + 2
	case "seen":
		tVal, _ := time.Parse(time.RFC3339Nano, cur.SortVal)
		clause := fmt.Sprintf("(last_seen, id) > ($%d, $%d)", idx, idx+1)
		return clause, []any{tVal, idVal}, idx + 2
	case "-age":
		tVal, _ := time.Parse(time.RFC3339Nano, cur.SortVal)
		clause := fmt.Sprintf("(first_seen, id) < ($%d, $%d)", idx, idx+1)
		return clause, []any{tVal, idVal}, idx + 2
	case "age":
		tVal, _ := time.Parse(time.RFC3339Nano, cur.SortVal)
		clause := fmt.Sprintf("(first_seen, id) > ($%d, $%d)", idx, idx+1)
		return clause, []any{tVal, idVal}, idx + 2
	case "severity":
		val, _ := strconv.Atoi(cur.SortVal)
		clause := fmt.Sprintf("((CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END), id) < ($%d, $%d)", idx, idx+1)
		return clause, []any{val, idVal}, idx + 2
	case "-score":
		fallthrough
	default:
		val, _ := strconv.Atoi(cur.SortVal)
		clause := fmt.Sprintf("(risk_score, id) < ($%d, $%d)", idx, idx+1)
		return clause, []any{val, idVal}, idx + 2
	}
}

func parseDurationStr(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "w") {
		num, err := strconv.Atoi(strings.TrimSuffix(s, "w"))
		if err != nil {
			return 0, err
		}
		return time.Duration(num*7*24) * time.Hour, nil
	}
	if strings.HasSuffix(s, "d") {
		num, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, err
		}
		return time.Duration(num*24) * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// flipAgeOp turns an age comparison into the comparison on the timestamp: "older than 30d" is
// first_seen < NOW() - 30d, so the direction flips.
func flipAgeOp(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">=":
		return "<="
	}
	return "<"
}

// likeEscape makes a value literal inside a LIKE pattern: %, _ and the escape character itself (PostgreSQL's default,
// a backslash) match only themselves. A search for path:src/my_file.go must not match src/myXfile.go (D197).
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
