package report

import "testing"

func TestVisual(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"no letter from right to left", "Payments API (v2)", "Payments API (v2)"},
		{"empty", "", ""},
		// beh, alef, beh: initial beh joins a final alef, which joins nothing after it.
		{"joined and turned", "باب", "\uFE8F\uFE8E\uFE91"},
		{"lam and alef are one sign", "لا", "\uFEFB"},
		{"after a joining letter", "بلا", "\uFEFC\uFE91"},
		{"in the middle", "ببب", "\uFE90\uFE92\uFE91"},
		{"a hamza joins nothing", "بء", "\uFE80\uFE8F"},
		{"vowel signs are left out", "بَب", "\uFE90\uFE91"},
		{"a number keeps its order", "باب 25", "25 \uFE8F\uFE8E\uFE91"},
		{"a bracket faces the other way", "(باب)", "(\uFE8F\uFE8E\uFE91)"},
		{"in a line from left to right", "app باب 25 x", "app 25 \uFE8F\uFE8E\uFE91 x"},
		{"words from left to right in the other", "باب web app باب", "\uFE8F\uFE8E\uFE91 web app \uFE8F\uFE8E\uFE91"},
	} {
		if got := visual(c.in); got != c.want {
			t.Errorf("%s: %q is drawn as %+q, not %+q", c.name, c.in, got, c.want)
		}
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb\tc": "a b c", "a\x00b\x1bc": "abc", "a\u202eb": "ab", "ship \U0001F680": "ship \u25A1", "\xff": "", "é—x": "é—x",
	} {
		if got := clean(in); got != want {
			t.Errorf("%q becomes %q, not %q", in, got, want)
		}
	}
}
