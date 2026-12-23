package enrich

import (
	"fmt"
	"strings"

	"rampart/internal/domain"
)

// fieldRule builds the SQL that decides whether a write may set one field of a vulnerability (docs/35 D9, D203). Each
// field records the source it came from. A source sets a field that is empty, a field it set before, and a field of a
// source that comes after it in the order. A source that no longer states its own field clears it, so the next one in
// the order can fill it at its next write (not one with several records for a CVE: see many).
type fieldRule struct {
	source string // SQL: the source writing
	order  string // SQL: text[], the most trusted first
	has    string // SQL: whether the new row states the field
	empty  string // SQL: whether the stored row lacks it
	owner  string // SQL: the source of the stored field
	// many: the source has several records for one CVE (OSV: GHSA, PYSEC, GO...), so a record without the field does not
	// say that the source stopped stating it.
	many bool
}

func (r fieldRule) rank(source string) string {
	return "COALESCE(array_position(" + r.order + ", " + source + "), 1000)"
}

func (r fieldRule) wins() string {
	own := r.owner + " = " + r.source
	if r.many {
		own += " AND " + r.has
	}
	return "((" + own + ") OR (" + r.has + " AND (" + r.empty + " OR " + r.rank(r.source) + " < " + r.rank(r.owner) + ")))"
}

// set is `column = the new value or the stored one` for each column of the field, and its owner.
func (r fieldRule) set(ownerCol string, cols ...string) string {
	var out []string
	for _, c := range cols {
		out = append(out, fmt.Sprintf("%s = CASE WHEN %s THEN EXCLUDED.%s ELSE vulnerability.%s END", c, r.wins(), c, c))
	}
	out = append(out, fmt.Sprintf("%s = CASE WHEN %s THEN CASE WHEN %s THEN %s END ELSE vulnerability.%s END", ownerCol, r.wins(), r.has, r.source, ownerCol))
	return strings.Join(out, ",\n")
}

// The stored rows of before D203 name no source. A description came from whoever wrote first or last, so any source may
// replace it. A score or a CWE came from NVD, except a score whose metric says OSV.
func descriptionRule(source, order string) fieldRule {
	return fieldRule{source: source, order: order, has: "EXCLUDED.description IS NOT NULL", empty: "vulnerability.description IS NULL",
		owner: "COALESCE(vulnerability.description_source, '')"}
}

func cvssRule(source, order string) fieldRule {
	return fieldRule{source: source, order: order, has: "EXCLUDED.cvss_best_vector IS NOT NULL",
		empty: "(vulnerability.cvss_best_vector IS NULL AND vulnerability.cvss_best_score IS NULL)",
		owner: "COALESCE(vulnerability.cvss_source, CASE WHEN vulnerability.cvss->0->>'source' = 'osv' THEN 'osv' ELSE 'nvd' END)"}
}

func cweRule(source, order string) fieldRule {
	return fieldRule{source: source, order: order, has: "cardinality(EXCLUDED.cwes) > 0", empty: "cardinality(vulnerability.cwes) = 0",
		owner: "COALESCE(vulnerability.cwes_source, 'nvd')"}
}

// advisorySource is the source of one OSV record. OSV republishes GitHub's advisories under their GHSA id, so those
// are GitHub's word; the feed's name stands for the rest, and a record read on demand is OSV's.
func advisorySource(feed, id string) string {
	switch {
	case feed != SourceOSV && feed != "osv-live":
		return feed // a custom feed
	case strings.HasPrefix(strings.ToUpper(id), "GHSA-"):
		return domain.SourceGHSA
	}
	return SourceOSV
}

// SetPrecedence sets the order the sources of a description, a score and a CWE are trusted in (nil: the default).
func (s *FeedSyncer) SetPrecedence(order []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.precedence = order
}

func (s *FeedSyncer) order(field string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return domain.SourceOrder(field, s.precedence)
}
