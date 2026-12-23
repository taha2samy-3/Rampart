package sqlbuilder

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/query/grammar"
)

func TestLikeEscape(t *testing.T) {
	cases := map[string]string{
		"":                 "",
		"plain":            "plain",
		"my_file.go":       `my\_file.go`,
		"100%":             `100\%`,
		`a\b`:              `a\\b`,
		`%_\`:              `\%\_\\`,
		`\%`:               `\\\%`,
		"CVE-2024-1":       "CVE-2024-1",
		"pkg:npm/@a/b_c%d": `pkg:npm/@a/b\_c\%d`,
	}
	for in, want := range cases {
		if got := likeEscape(in); got != want {
			t.Errorf("likeEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// build parses q and returns the SQL and its arguments.
func build(t *testing.T, q string) (string, []any) {
	t.Helper()
	parsed, err := grammar.Parse(q)
	if err != nil {
		t.Fatalf("parse %q: %v", q, err)
	}
	sql, args, err := BuildFindingQuery(uuid.New(), "id", &parsed, "-score", 10, nil)
	if err != nil {
		t.Fatalf("build %q: %v", q, err)
	}
	return sql, args
}

// placeholders checks that the SQL names exactly $1..$len(args): a filter that adds two arguments must number both.
func placeholders(t *testing.T, sql string, args []any) {
	t.Helper()
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`\$(\d+)`).FindAllStringSubmatch(sql, -1) {
		seen[m[1]] = true
	}
	for i := 1; i <= len(args); i++ {
		if !seen[fmt.Sprint(i)] {
			t.Errorf("argument $%d is not used in: %s", i, sql)
		}
		delete(seen, fmt.Sprint(i))
	}
	if len(seen) > 0 {
		t.Errorf("placeholders without an argument %v in: %s (args %v)", seen, sql, args)
	}
}

func hasArg(args []any, want any) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

// An exact CVE is compared with =, never as a pattern, and finding.vulnerability_id stands alone in the comparison: inside
// upper() row-level security keeps it out of the index (D218).
func TestCVEExactIsIndexableEquality(t *testing.T) {
	for _, q := range []string{"cve:CVE-2024-10042", "cve:cve-2024-10042", "cve:GHSA-abcd-efgh-ijkl"} {
		sql, args := build(t, q)
		placeholders(t, sql, args)
		if strings.Contains(sql, "ILIKE") || strings.Contains(sql, "vulnerability_id LIKE") {
			t.Errorf("%s: an exact id must not be a pattern: %s", q, sql)
		}
		for _, frag := range []string{"vulnerability_id = ANY(ARRAY(", "FROM vulnerability WHERE upper(id) = $", "upper(alias) = $", "SELECT alias FROM vulnerability_alias WHERE upper(vulnerability_id) = $"} {
			if !strings.Contains(sql, frag) {
				t.Errorf("%s: missing %q in %s", q, frag, sql)
			}
		}
		want := strings.ToUpper(strings.TrimPrefix(q, "cve:"))
		if !hasArg(args, want) {
			t.Errorf("%s: the id is not passed upper-cased (%q) in %v", q, want, args)
		}
	}
}

// A CVE that holds % or _ is an id, not a pattern.
func TestCVEValueIsNeverAPattern(t *testing.T) {
	sql, args := build(t, "cve:CVE_2024%")
	placeholders(t, sql, args)
	if !hasArg(args, "CVE_2024%") {
		t.Errorf("an exact id is compared as typed (upper-cased), got %v", args)
	}
	if strings.Contains(sql, "LIKE") {
		t.Errorf("an exact id became a pattern: %s", sql)
	}
}

func TestCVEPrefix(t *testing.T) {
	sql, args := build(t, "cve:ghsa_x-*")
	placeholders(t, sql, args)
	if !strings.Contains(sql, "upper(vulnerability_id) LIKE $") || !strings.Contains(sql, "upper(alias) LIKE $") {
		t.Errorf("a prefix is a LIKE on upper(): %s", sql)
	}
	if !hasArg(args, `GHSA\_X-%`) {
		t.Errorf("the prefix is escaped, upper-cased and ends in %%: %v", args)
	}
}

// Every filter that builds a LIKE pattern escapes what was typed.
func TestLikeFiltersEscapeTheValue(t *testing.T) {
	cases := []struct{ q, want string }{
		{"path:src/my_file.go", `src/my\_file.go%`},
		{"path:src/100%/*", `src/100\%/%`},
		{"purl:pkg:npm/a_b", `pkg:npm/a\_b%`},
		{"asset:repo_1", `repo\_1%`},
		{"rule:rules.r_4*", `rules.r\_4%`},
	}
	for _, c := range cases {
		sql, args := build(t, c.q)
		placeholders(t, sql, args)
		if !hasArg(args, c.want) {
			t.Errorf("%s: want argument %q, got %v", c.q, c.want, args)
		}
	}
}

// app:<name> compares the slug as typed and the name as an escaped pattern: two arguments, both numbered.
func TestAppNameTwoArguments(t *testing.T) {
	sql, args := build(t, "app:pay_ments severity:high")
	placeholders(t, sql, args)
	if !hasArg(args, "pay_ments") || !hasArg(args, `pay\_ments`) {
		t.Errorf("want the slug as typed and the escaped name, got %v", args)
	}
	if !strings.Contains(sql, "severity = $") {
		t.Errorf("the filter after app: lost its place: %s", sql)
	}
}

func TestRuleExactUsesEquality(t *testing.T) {
	sql, args := build(t, "rule:rules.r42")
	placeholders(t, sql, args)
	if !strings.Contains(sql, "rule_id = $") || strings.Contains(sql, "rule_id ILIKE") {
		t.Errorf("an exact rule is = (idx_finding_tenant_rule): %s", sql)
	}
}
