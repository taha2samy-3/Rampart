package domain

import (
	"slices"
	"strings"
	"testing"
)

// The example file of GitHub's "About code owners" (read 2026-12-23), line for line, and what GitHub says each line
// means. Each case is one rule alone, so the rule's own meaning is checked; the whole file is checked after.
func TestCodeowners_GitHubExamples(t *testing.T) {
	for _, tc := range []struct {
		rule        string
		match, skip []string
	}{
		{"*       @global-owner1 @global-owner2", []string{"README.md", "a/b/c.go", ".github/x"}, nil},
		{"*.js    @js-owner #This is an inline comment.", []string{"app.js", "web/src/app.js"}, []string{"app.jsx", "app.ts"}},
		{"*.go docs@example.com", []string{"main.go", "cmd/x/main.go"}, []string{"main.goo"}},
		{"*.txt @octo-org/octocats", []string{"a.txt", "deep/er/a.txt"}, []string{"a.txt.bak"}},
		// "owns any files in the build/logs directory at the root of the repository and any of its subdirectories"
		{"/build/logs/ @doctocat", []string{"build/logs/a.log", "build/logs/x/y.log"}, []string{"src/build/logs/a.log", "build/logs"}},
		// "will match files like docs/getting-started.md but not further nested files like docs/build-app/troubleshooting.md"
		{"docs/* docs@example.com", []string{"docs/getting-started.md"}, []string{"docs/build-app/troubleshooting.md", "x/docs/a.md"}},
		// "owns any file in an apps directory anywhere in your repository"
		{"apps/ @octocat", []string{"apps/a.go", "src/apps/b/c.go"}, []string{"apps", "myapps/a.go"}},
		// "owns any file in the /docs directory in the root of your repository and any of its subdirectories"
		{"/docs/ @doctocat", []string{"docs/a.md", "docs/x/y.md"}, []string{"src/docs/a.md"}},
		{"/scripts/ @doctocat @octocat", []string{"scripts/run.sh"}, []string{"src/scripts/run.sh"}},
		// "owns any file in a /logs directory such as /build/logs, /scripts/logs, and /deeply/nested/logs"
		{"**/logs @octocat", []string{"logs/a", "build/logs/a", "scripts/logs/a", "deeply/nested/logs/a/b"}, []string{"build/logsx/a", "catalogs/a"}},
	} {
		co := ParseCodeowners(tc.rule)
		if len(co.Rules()) != 1 || len(co.Invalid) != 0 {
			t.Fatalf("%q: rules %+v invalid %v", tc.rule, co.Rules(), co.Invalid)
		}
		for _, p := range tc.match {
			if co.Match(p) == nil {
				t.Errorf("%q should own %q", tc.rule, p)
			}
		}
		for _, p := range tc.skip {
			if got := co.Match(p); got != nil {
				t.Errorf("%q should not own %q (got %v)", tc.rule, p, got)
			}
		}
	}
}

func TestCodeowners_LastMatchWinsAndEmptyOwnersUnown(t *testing.T) {
	co := ParseCodeowners(`
*       @global-owner1 @global-owner2
*.js    @js-owner #This is an inline comment.
/apps/ @octocat
/apps/github
/apps/web @doctocat
`)
	for path, want := range map[string][]string{
		"README.md":         {"@global-owner1", "@global-owner2"},
		"src/app.js":        {"@js-owner"},
		"apps/api/main.go":  {"@octocat"},
		"apps/api/ui.js":    {"@octocat"}, // the later /apps/ rule beats *.js
		"apps/github/x.go":  nil,          // "/apps/github" with no owners: no owner
		"apps/web/index.js": {"@doctocat"},
	} {
		if got := co.Match(path); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

// Lines GitHub skips: negation, character ranges, an escaped #, and owners that are not owners.
func TestCodeowners_InvalidLinesAreSkipped(t *testing.T) {
	co := ParseCodeowners(strings.Join([]string{
		"!secret.txt @a",  // 1: negation does not work
		"*.[ch] @a",       // 2: character ranges do not work
		`\#notes @a`,      // 3: escaping a leading # does not work
		"*.md justaname",  // 4: not @user, @org/team or an e-mail
		"# a comment",     // 5: a comment, not invalid
		"",                // 6
		"*.go @go-owners", // 7: valid
		"*.py @",          // 8: an empty handle
	}, "\n"))
	if !slices.Equal(co.Invalid, []int{1, 2, 3, 4, 8}) {
		t.Fatalf("invalid lines %v", co.Invalid)
	}
	if len(co.Rules()) != 1 || co.Rules()[0].Line != 7 {
		t.Fatalf("rules %+v", co.Rules())
	}
	if co.Match("secret.txt") != nil || co.Match("a.c") != nil {
		t.Fatal("a skipped line must not match")
	}
}

func TestCodeowners_Paths(t *testing.T) {
	co := ParseCodeowners("/src/**/test/ @qa\nsrc/*.go @go\n?.md @short\nvendor/** @vendor")
	for path, want := range map[string]string{
		"src/test/a.go":     "@qa",
		"src/a/b/test/c.go": "@qa",
		"src/main.go":       "@go",
		"/src/main.go":      "@go", // a leading slash in the finding's path is ignored
		"./src/main.go":     "@go",
		"src/x/main.go":     "",
		"a.md":              "@short",
		"ab.md":             "",
		"vendor/a/b/c":      "@vendor",
		"src/vendor/a":      "",
		"":                  "",
	} {
		got := ""
		if o := co.Match(path); len(o) > 0 {
			got = o[0]
		}
		if got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
		}
	}
	// Paths are case sensitive, as on GitHub.
	if ParseCodeowners("/Docs/ @a").Match("docs/x") != nil {
		t.Error("paths are case sensitive")
	}
	// Regular-expression characters in a pattern are literal.
	if co := ParseCodeowners("a+b.(c) @a"); co.Match("a+b.(c)") == nil || co.Match("aab.xc") != nil {
		t.Error("pattern characters must be literal")
	}
}

func TestCodeownersAssignee(t *testing.T) {
	members := map[string]bool{"alice@example.com": true, "bob@example.com": true}
	is := func(e string) bool { return members[e] }
	for _, tc := range []struct {
		owners []string
		want   string
	}{
		{[]string{"@octo-org/team", "Alice@Example.com", "bob@example.com"}, "alice@example.com"},
		{[]string{"carol@example.com", "bob@example.com"}, "bob@example.com"},
		{[]string{"@alice", "@org/team"}, ""},
		{[]string{"carol@example.com"}, ""},
		{nil, ""},
	} {
		if got := CodeownersAssignee(tc.owners, is); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.owners, got, tc.want)
		}
	}
}

func FuzzCodeownersMatch(f *testing.F) {
	f.Add("*.js @a\n/docs/ @b\n**/logs @c\ndocs/* @d", "docs/a/b.js")
	f.Add("/a/**/b/ @x", "a/b/c")
	f.Fuzz(func(t *testing.T, content, path string) {
		co := ParseCodeowners(content)
		got := co.Match(path)
		// Whatever matched is the owner list of one valid rule.
		if got != nil {
			found := false
			for _, r := range co.Rules() {
				if slices.Equal(r.Owners, got) {
					found = true
				}
			}
			if !found {
				t.Fatalf("owners %v are not those of any rule", got)
			}
		}
		// "*" alone owns every non-empty path.
		if p := strings.TrimPrefix(strings.TrimPrefix(path, "./"), "/"); p != "" {
			if ParseCodeowners("* @all").Match(path) == nil {
				t.Fatalf("* does not own %q", path)
			}
		}
	})
}

// D264: the team is the last part of the first owner that is a team; people, GitLab roles and broken names are not teams.
func TestCodeownersTeam(t *testing.T) {
	for _, c := range []struct {
		owners []string
		want   string
	}{
		{nil, ""},
		{[]string{"@acme/payments"}, "payments"},
		{[]string{"@mona", "mona@acme.example", "@acme/payments", "@acme/web"}, "payments"},
		{[]string{"@group/sub/team"}, "team"},
		{[]string{"@acme/Payments"}, "Payments"},
		{[]string{"@@maintainer"}, ""},
		{[]string{"@@org/role"}, ""},
		{[]string{"@mona", "docs@acme.example"}, ""},
		{[]string{"a/b@acme.example"}, ""},
		{[]string{"@acme/"}, ""},
		{[]string{"@/payments"}, ""},
		{[]string{"@acme/" + strings.Repeat("t", 129), "@acme/web"}, "web"},
	} {
		if got := CodeownersTeam(c.owners); got != c.want {
			t.Errorf("%v: %q, want %q", c.owners, got, c.want)
		}
	}
}

func TestApplicationTeam(t *testing.T) {
	for _, c := range []struct{ chosen, resource, catalog, team, source, name string }{
		{"", "", "", "", "", ""},
		{"core", "billing", "group:default/web", "core", "manual", "core"},
		{"", "billing", "group:default/web", "billing", "resource", "billing"},
		{"", "", "group:default/web", "group:default/web", "backstage", "web"},
		{"", "", "group:web", "group:web", "backstage", "web"},
		{"", "", "user:default/jane", "user:default/jane", "backstage", ""},
		{"a/b", "", "", "a/b", "manual", "a/b"},
	} {
		team, source := ApplicationTeam(c.chosen, c.resource, c.catalog)
		if team != c.team || source != c.source || TeamName(team) != c.name {
			t.Errorf("%+v: %q %q %q", c, team, source, TeamName(team))
		}
	}
}
