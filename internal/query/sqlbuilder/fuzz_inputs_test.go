package sqlbuilder

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"rampart/internal/query/grammar"
)

var placeholderRE = regexp.MustCompile(`\$(\d+)`)

// checkPlaceholders: every $N in the SQL has an argument, and every argument is used. A wrong index would bind a
// user's value to the wrong column (or fail at run time); an unused argument is a value the filter dropped.
func checkPlaceholders(t *testing.T, what, sqlStr string, args []any) {
	t.Helper()
	used := map[int]bool{}
	for _, m := range placeholderRE.FindAllStringSubmatch(sqlStr, -1) {
		n, _ := strconv.Atoi(m[1])
		if n < 1 || n > len(args) {
			t.Fatalf("%s: $%d with %d arguments\n%s", what, n, len(args), sqlStr)
		}
		used[n] = true
	}
	for i := 1; i <= len(args); i++ {
		if !used[i] {
			t.Fatalf("%s: argument $%d (%v) is not used\n%s", what, i, args[i-1], sqlStr)
		}
	}
}

// The filter a user types in the findings screen goes through the grammar into SQL (D16, D28).
func FuzzBuildFindingQuery(f *testing.F) {
	for _, s := range []string{
		"state:open severity:critical,high", "-state:open", "score:>=500", "rule:rules.r3", "cwe:89 app:shop",
		"r3", "cve:CVE-2024-1 OR cve:GHSA-x", "age:>30d", "tag:a,b path:src/*.go", "x'; DROP TABLE finding;--",
		"owner:me kev:true fix:true sla:breached", "4b0c6f5e-2a51-4c8e-9a1f-0d3b7e2c9f10", "",
	} {
		f.Add(s, "-score")
	}
	f.Add("state:open", "severity")
	f.Add("state:open", "-seen")
	f.Add("state:open", "age")
	tenant := uuid.MustParse("6f1c1a7e-0b9b-4a51-9a63-2f2a5c4a0d11")
	f.Fuzz(func(t *testing.T, filter, sortKey string) {
		var q *grammar.Query
		if filter != "" {
			pq, err := grammar.Parse(filter)
			if err != nil {
				return
			}
			q = &pq
		}
		sqlStr, args, err := BuildFindingQuery(tenant, "id", q, sortKey, 50, nil)
		if err == nil {
			checkPlaceholders(t, "query "+filter+" sort "+sortKey, sqlStr, args)
			if len(args) == 0 || args[0] != tenant {
				t.Fatalf("the first argument is not the tenant: %v", args)
			}
		}
		countSQL, countArgs := BuildCountQuery(tenant, q)
		checkPlaceholders(t, "count "+filter, countSQL, countArgs)
	})
}

// A cursor is given back by the client: its fields round-trip, and whatever is decoded was signed.
func FuzzCursor(f *testing.F) {
	f.Add("-score", "850", "4b0c6f5e-2a51-4c8e-9a1f-0d3b7e2c9f10", "state:open", "garbage.00")
	f.Add("", "", "", "", "")
	secret := []byte("test-secret-key-32-bytes-minimum")
	f.Fuzz(func(t *testing.T, sortKey, sortVal, id, filter, token string) {
		c := Cursor{SortKey: sortKey, SortVal: sortVal, ID: id, Filter: filter}
		got, err := DecodeCursor(c.Encode(secret), secret)
		if err != nil {
			t.Fatalf("a cursor it encoded does not decode: %v", err)
		}
		if *got != c {
			// JSON replaces invalid UTF-8 with U+FFFD; such a cursor cannot be produced from a real position.
			for _, s := range []string{sortKey, sortVal, id, filter} {
				if !isValidUTF8(s) {
					return
				}
			}
			t.Fatalf("round trip: %+v became %+v", c, *got)
		}
		// An arbitrary token never panics. A forged one is not expected to pass: that is the exhaustive
		// TestDecodeCursorRefusesEveryOneCharacterChange, not something a fuzzer finds by chance.
		_, _ = DecodeCursor(token, secret)
	})
}

func isValidUTF8(s string) bool {
	for _, r := range s {
		if r == '\uFFFD' {
			return false
		}
	}
	return true
}
