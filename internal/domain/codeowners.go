package domain

import (
	"bufio"
	"regexp"
	"strings"
)

// MaxCodeownersBytes is GitHub's limit on a CODEOWNERS file ("CODEOWNERS files must be under 3 MB").
const MaxCodeownersBytes = 3 << 20

// CodeownerRule binds a path pattern to its owners: GitHub usernames (@user), teams (@org/team) or e-mail addresses.
// A rule with no owners removes ownership from what it matches (D186).
type CodeownerRule struct {
	Line    int
	Pattern string
	Owners  []string
	re      *regexp.Regexp
}

// Codeowners is a parsed CODEOWNERS file: its rules in file order, and the lines GitHub would skip as invalid.
type Codeowners struct {
	rules   []CodeownerRule
	Invalid []int
}

// Rules returns the valid rules in file order.
func (c *Codeowners) Rules() []CodeownerRule {
	if c == nil {
		return nil
	}
	return c.rules
}

// ParseCodeowners reads a CODEOWNERS file as GitHub does (docs: "About code owners", read 2026-12-23). A pattern
// follows gitignore's format, except that "!" (negation), "[ ]" (character ranges) and "\#" (escaping a leading #) do
// not work: GitHub skips such a line, and so does this. A line starting with # is a comment, and # starts an inline
// comment after the pattern.
func ParseCodeowners(content string) *Codeowners {
	co := &Codeowners{}
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), MaxCodeownersBytes)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			if j := strings.Index(line[i:], "#"); j >= 0 {
				line = strings.TrimSpace(line[:i+j]) // an inline comment after the pattern
			}
		}
		fields := strings.Fields(line)
		pattern := fields[0]
		re, ok := codeownersPattern(pattern)
		if !ok {
			co.Invalid = append(co.Invalid, n)
			continue
		}
		owners := fields[1:]
		valid := true
		for _, o := range owners {
			if !strings.Contains(o, "@") || o == "@" {
				valid = false // neither @user, @org/team nor an e-mail
			}
		}
		if !valid {
			co.Invalid = append(co.Invalid, n)
			continue
		}
		co.rules = append(co.rules, CodeownerRule{Line: n, Pattern: pattern, Owners: owners, re: re})
	}
	return co
}

// Match returns the owners of a repository path: those of the last rule that matches, or none (also when that rule
// has no owners). The path is relative to the repository root; a leading "/" or "./" is ignored.
func (c *Codeowners) Match(path string) []string {
	return c.MatchWithCache(path, nil)
}

// MatchWithCache evaluates rules in reverse order so the last matching rule wins on the first hit,
// caching normalized path lookups when cache is non-nil.
func (c *Codeowners) MatchWithCache(path string, cache map[string][]string) []string {
	if c == nil {
		return nil
	}
	p := strings.TrimPrefix(strings.TrimPrefix(path, "./"), "/")
	if p == "" {
		return nil
	}
	if cache != nil {
		if owners, ok := cache[p]; ok {
			return owners
		}
	}
	var owners []string
	for i := len(c.rules) - 1; i >= 0; i-- {
		if c.rules[i].re.MatchString(p) {
			owners = c.rules[i].Owners
			break
		}
	}
	if cache != nil {
		cache[p] = owners
	}
	return owners
}

// codeownersPattern turns a gitignore-style pattern into a regular expression over a path relative to the root.
//   - A pattern with a "/" at its start or in its middle is anchored at the root; otherwise it matches at any depth.
//   - A trailing "/" matches a directory: everything under it.
//   - "*" matches within one path segment, "?" one character of a segment; a leading "**/", a "/**/" and a trailing
//     "/**" match across segments.
//   - A pattern that ends in a "/*" segment matches only the entries directly in that directory (GitHub: "docs/*"
//     matches docs/getting-started.md but not docs/build-app/troubleshooting.md).
//   - Any other pattern matches a file of that name or a directory of that name and everything under it
//     ("**/logs", "/apps/github").
func codeownersPattern(pat string) (*regexp.Regexp, bool) {
	if strings.HasPrefix(pat, "!") || strings.ContainsAny(pat, "[]") || strings.HasPrefix(pat, `\`) {
		return nil, false
	}
	dirOnly := strings.HasSuffix(pat, "/")
	p := strings.TrimSuffix(pat, "/")
	anchored := strings.HasPrefix(p, "/") || strings.Contains(strings.TrimPrefix(p, "/"), "/")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return nil, false
	}
	segs := strings.Split(p, "/")
	if segs[0] == "**" { // "**/logs" matches at any depth: the leading ** is the anchor's opposite
		anchored = false
		segs = segs[1:]
		if len(segs) == 0 {
			return regexp.MustCompile(`(?s)\A.*\z`), true
		}
	}
	var b strings.Builder
	b.WriteString(`(?s)\A`) // (?s): a path may hold any byte but "/", a newline too
	if !anchored {
		b.WriteString(`(?:.*/)?`)
	}
	for i, s := range segs {
		last := i == len(segs)-1
		switch {
		case s == "**" && last:
			b.WriteString(`.*`) // trailing /**
			continue
		case s == "**":
			b.WriteString(`(?:.*/)?`) // /**/
			continue
		}
		for _, r := range s {
			switch r {
			case '*':
				b.WriteString(`[^/]*`)
			case '?':
				b.WriteString(`[^/]`)
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		if !last {
			b.WriteString(`/`)
		}
	}
	last := segs[len(segs)-1]
	switch {
	case last == "**":
	case dirOnly:
		b.WriteString(`/.*`)
	case last == "*" && len(segs) > 1:
		// docs/*: the entries directly in docs
	default:
		b.WriteString(`(?:/.*)?`)
	}
	b.WriteString(`\z`)
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, false
	}
	return re, true
}

// CodeownersAssignee is the owner Rampart assigns from the code owners of a path (D59, D186): the first of them that is
// the e-mail of a member of the tenant, lowercased, or "" when none is. GitHub usernames and teams are kept as the
// finding's code owners but are not Rampart identities.
func CodeownersAssignee(owners []string, isMember func(email string) bool) string {
	for _, o := range owners {
		if strings.HasPrefix(o, "@") {
			continue
		}
		e := strings.ToLower(o)
		if isMember(e) {
			return e
		}
	}
	return ""
}

// CodeownersTeam is the team Rampart assigns from the code owners of a path (D264): the name of the first of them that is
// a team, or "" when none is. GitHub writes a team as @organisation/team and GitLab a subgroup as @group/subgroup: the
// name is the last part, because a file names the teams of its own organisation only. The whole text stays in the
// finding's code owners. A GitLab role (@@maintainer) is not a team.
func CodeownersTeam(owners []string) string {
	for _, o := range owners {
		if !strings.HasPrefix(o, "@") || strings.HasPrefix(o, "@@") {
			continue
		}
		if i := strings.LastIndex(o, "/"); i > 1 && i < len(o)-1 {
			if name := o[i+1:]; ValidTeam(name) == nil {
				return name
			}
		}
	}
	return ""
}

// ApplicationTeam is the team of an application, and where it comes from: the one a person chose in Rampart ("manual"),
// else the one its resource names ("resource"), else the owner of its Backstage entity ("backstage").
func ApplicationTeam(chosen, resource, catalogOwner string) (team, source string) {
	switch {
	case chosen != "":
		return chosen, "manual"
	case resource != "":
		return resource, "resource"
	case catalogOwner != "":
		return catalogOwner, "backstage"
	}
	return "", ""
}

// TeamName is the plain name in an application's team: a Backstage group (group:default/payments) is "payments", a
// Backstage user is a person and no team, and any other text is the name itself.
func TeamName(team string) string {
	if rest, ok := strings.CutPrefix(team, "group:"); ok {
		return rest[strings.LastIndex(rest, "/")+1:]
	}
	if strings.HasPrefix(team, "user:") {
		return ""
	}
	return team
}
