package domain

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNoteMentions(t *testing.T) {
	cases := []struct {
		note string
		want []string
	}{
		{"", nil},
		{"no mention here", nil},
		{"@mona@acme.example please look", []string{"mona@acme.example"}},
		{"cc @Mona@ACME.example.", []string{"mona@acme.example"}},           // lower-cased; the full stop is not the address
		{"(@a@x.io), @b@y.co.uk; @a@x.io", []string{"a@x.io", "b@y.co.uk"}}, // once each, in order
		{"@first.last+sec@sub.acme-corp.example!", []string{"first.last+sec@sub.acme-corp.example"}},
		{"line one\n@sara@acme.example", []string{"sara@acme.example"}}, // at the start of a line
		{"mail mona@acme.example about it", nil},                        // an address alone is not a mention
		{"see foo@mona@acme.example", nil},                              // inside another address
		{"a.@mona@acme.example", nil},                                   // glued to a word
		{"@mona", nil},                                                  // a bare name names nobody for sure
		{"@mona@localhost", nil},                                        // no top-level domain
		{"@@mona@acme.example", nil},                                    // a doubled @ is not a mention
		{"@mona@acme.e", nil},                                           // a one-letter TLD
		{"\t@tab@acme.example and\u00a0@nbsp@acme.example", []string{"tab@acme.example", "nbsp@acme.example"}},
	}
	for _, c := range cases {
		if got := NoteMentions(c.note); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.note, got, c.want)
		}
	}
}

func TestNoteMentionsAreBounded(t *testing.T) {
	var b strings.Builder
	for i := range MaxNoteMentions + 15 {
		fmt.Fprintf(&b, "@p%d@acme.example ", i)
	}
	got := NoteMentions(b.String())
	if len(got) != MaxNoteMentions || got[0] != "p0@acme.example" || got[MaxNoteMentions-1] != fmt.Sprintf("p%d@acme.example", MaxNoteMentions-1) {
		t.Fatalf("%d mentions: %v", len(got), got)
	}
}

func FuzzNoteMentions(f *testing.F) {
	f.Add("cc @mona@acme.example and @sara@acme.example.")
	f.Add("@@a@b.co")
	f.Fuzz(func(t *testing.T, note string) {
		got := NoteMentions(note)
		if len(got) > MaxNoteMentions {
			t.Fatalf("%d mentions", len(got))
		}
		seen := map[string]bool{}
		for _, m := range got {
			// Each is lower-case, unique, one "@", and written in the note after an "@" (case aside).
			if m != strings.ToLower(m) || seen[m] || strings.Count(m, "@") != 1 || !strings.Contains(strings.ToLower(note), "@"+m) {
				t.Fatalf("mention %q of %q", m, note)
			}
			seen[m] = true
		}
	})
}
