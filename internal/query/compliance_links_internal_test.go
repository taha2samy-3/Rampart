package query

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/query/grammar"
	"rampart/internal/store"
)

func ids(n int) []uuid.UUID {
	out := make([]uuid.UUID, n)
	for i := range out {
		out[i] = domain.NewID()
	}
	return out
}

// A link lists the applications that the count is of. When they do not fit there is no link, never one without them.
func TestScopedQuery(t *testing.T) {
	one := domain.NewID()
	for name, c := range map[string]struct {
		q     string
		app   *uuid.UUID
		apps  []uuid.UUID
		names int // applications in the filter
		none  bool
	}{
		"all of the tenant":       {q: "cwe:89"},
		"one":                     {q: "cwe:89", app: &one, apps: []uuid.UUID{one}, names: 1},
		"51 of them":              {q: "cwe:89", apps: ids(51), names: 51},
		"too many":                {q: "cwe:89", apps: ids(200), none: true},
		"none in scope":           {q: "cwe:89", apps: []uuid.UUID{}, none: true},
		"long before the scope":   {q: "rule:" + strings.Repeat("x", grammar.MaxQueryLen-20), app: &one, none: true},
		"as long as it may be":    {q: strings.Repeat("x", grammar.MaxQueryLen-len(" app:")-36), app: &one, names: 1},
		"one byte more than that": {q: strings.Repeat("x", grammar.MaxQueryLen-len(" app:")-35), app: &one, none: true},
		"no filter":               {app: &one},
	} {
		got, err := scopedQuery(c.q, c.app, c.apps)
		if (err != nil) != c.none || c.none && got != "" {
			t.Errorf("%s: %q %v", name, got, err)
			continue
		}
		if got == "" {
			continue
		}
		q, err := grammar.Parse(got)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		n := 0
		for _, term := range q.Terms {
			if term.Field == "app" {
				n = len(term.Values)
			}
		}
		if n != c.names {
			t.Errorf("%s: %d applications in %.80s", name, n, got)
		}
	}
}

// query_exact is about query, queries_exact about queries: the first scanner's findings are not all.
func TestReadFramework_EachLinkSaysWhetherItIsAll(t *testing.T) {
	two := compliance.Control{ID: "C", Rules: []compliance.RuleMatch{{ScannerFamily: "one", RuleID: "R1"}, {ScannerFamily: "two", RuleID: "R2"}}}
	wild := two
	wild.Rules = append(append([]compliance.RuleMatch{}, two.Rules...), compliance.RuleMatch{ScannerFamily: "two", RuleID: "X*"})
	single := compliance.Control{ID: "C", Rules: two.Rules[:1]}
	for name, c := range map[string]struct {
		control    compliance.Control
		apps       []uuid.UUID
		exact, all bool
		links      int
	}{
		"two scanners":            {two, nil, false, true, 2},
		"two, one with a pattern": {wild, nil, false, false, 2},
		"one scanner":             {single, nil, true, false, 0},
		"two, 51 applications":    {two, ids(51), false, true, 2},
		"two, too many":           {two, ids(200), false, false, 0},
		"one, too many":           {single, ids(200), false, false, 0},
	} {
		st := readFramework(compliance.Framework{ID: "f", Controls: []compliance.Control{c.control}}, nil, c.apps,
			&controlFacts{counts: map[string]store.ControlCount{}}, time.Now())
		got := st.Controls[0]
		if got.QueryExact != c.exact || got.QueriesExact != c.all || len(got.Queries) != c.links {
			t.Errorf("%s: exact=%v all=%v links=%d", name, got.QueryExact, got.QueriesExact, len(got.Queries))
		}
		for _, q := range append([]compliance.FamilyQuery{{Query: got.Query}}, got.Queries...) {
			if c.apps != nil && q.Query != "" && !strings.Contains(q.Query, " app:") {
				t.Errorf("%s: a link to findings of every application: %.90s", name, q.Query)
			}
		}
	}
}
