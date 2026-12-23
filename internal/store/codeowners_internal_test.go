package store

import "testing"

// When CODEOWNERS may set a finding's owner (D186): only where nobody chose one.
func TestCodeownersMayAssign(t *testing.T) {
	cases := []struct {
		owner, source string
		want          bool
	}{
		{"", "", true},                           // nobody owns it
		{"a@x.example", "codeowners", true},      // the file set it: the file may change it
		{"", "codeowners", true},                 // (not stored, but harmless)
		{"a@x.example", "manual", false},         // a person assigned it
		{"", "manual", false},                    // a person cleared it: a choice too
		{"a@x.example", "", false},               // set before Rampart read CODEOWNERS: a person did
		{"a@x.example", "something-else", false}, // an unknown source is not the file's
	}
	for _, c := range cases {
		if got := codeownersMayAssign(c.owner, c.source); got != c.want {
			t.Errorf("owner %q source %q: got %v, want %v", c.owner, c.source, got, c.want)
		}
	}
}
