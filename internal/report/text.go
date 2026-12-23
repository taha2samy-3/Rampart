package report

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/bidi"
)

// The PDF library draws the characters it is given from left to right. Names come from people: an application or a campaign may have an
// Arabic one. So the letters are joined here, and put in the order in which they are seen.

// arabicForms is the isolated form of each letter in the block Arabic Presentation Forms-B, and whether it joins the letter after it. The
// final, initial and medial forms follow the isolated one.
var arabicForms = map[rune]struct {
	isolated rune
	dual     bool
}{
	0x0621: {0xFE80, false}, 0x0622: {0xFE81, false}, 0x0623: {0xFE83, false}, 0x0624: {0xFE85, false}, 0x0625: {0xFE87, false},
	0x0626: {0xFE89, true}, 0x0627: {0xFE8D, false}, 0x0628: {0xFE8F, true}, 0x0629: {0xFE93, false}, 0x062A: {0xFE95, true},
	0x062B: {0xFE99, true}, 0x062C: {0xFE9D, true}, 0x062D: {0xFEA1, true}, 0x062E: {0xFEA5, true}, 0x062F: {0xFEA9, false},
	0x0630: {0xFEAB, false}, 0x0631: {0xFEAD, false}, 0x0632: {0xFEAF, false}, 0x0633: {0xFEB1, true}, 0x0634: {0xFEB5, true},
	0x0635: {0xFEB9, true}, 0x0636: {0xFEBD, true}, 0x0637: {0xFEC1, true}, 0x0638: {0xFEC5, true}, 0x0639: {0xFEC9, true},
	0x063A: {0xFECD, true}, 0x0641: {0xFED1, true}, 0x0642: {0xFED5, true}, 0x0643: {0xFED9, true}, 0x0644: {0xFEDD, true},
	0x0645: {0xFEE1, true}, 0x0646: {0xFEE5, true}, 0x0647: {0xFEE9, true}, 0x0648: {0xFEED, false}, 0x0649: {0xFEEF, false},
	0x064A: {0xFEF1, true},
}

// lamAlef is the one sign for lam and the alef after it, by the alef.
var lamAlef = map[rune]rune{0x0622: 0xFEF5, 0x0623: 0xFEF7, 0x0625: 0xFEF9, 0x0627: 0xFEFB}

const (
	hamza   = 0x0621
	lam     = 0x0644
	tatweel = 0x0640
)

// join replaces Arabic letters by the form they have next to their neighbours. Vowel signs are left out: the forms do not carry them.
func join(in []rune) []rune {
	rs := make([]rune, 0, len(in))
	for _, r := range in {
		if r < 0x064B || r > 0x0652 {
			rs = append(rs, r)
		}
	}
	joinsNext := func(i int) bool { return i >= 0 && (rs[i] == tatweel || arabicForms[rs[i]].dual) }
	joinsPrevious := func(i int) bool {
		if i >= len(rs) {
			return false
		}
		_, letter := arabicForms[rs[i]]
		return rs[i] == tatweel || letter && rs[i] != hamza
	}
	out := make([]rune, 0, len(rs))
	for i := 0; i < len(rs); i++ {
		f, ok := arabicForms[rs[i]]
		if !ok {
			out = append(out, rs[i])
			continue
		}
		before := rs[i] != hamza && joinsNext(i-1)
		if rs[i] == lam && i+1 < len(rs) {
			if sign, ok := lamAlef[rs[i+1]]; ok {
				if before {
					sign++
				}
				out = append(out, sign)
				i++
				continue
			}
		}
		after := f.dual && joinsPrevious(i+1)
		form := f.isolated
		switch {
		case before && after:
			form += 3
		case after:
			form += 2
		case before:
			form++
		}
		out = append(out, form)
	}
	return out
}

var mirrored = map[rune]rune{'(': ')', ')': '(', '[': ']', ']': '[', '{': '}', '}': '{', '<': '>', '>': '<', '«': '»', '»': '«'}

// visual gives a line in the order in which it is drawn: a line without letters from right to left comes back as it is. It follows the
// Unicode bidirectional algorithm for what a name can hold: words of both directions, numbers, and what is between them.
func visual(s string) string {
	rs := []rune(s)
	const (
		neutral = iota
		left
		right
		number
	)
	class, base, rtl := make([]int, len(rs)), 0, false
	last := neutral
	for i, r := range rs {
		p, _ := bidi.LookupRune(r)
		switch p.Class() {
		case bidi.L:
			class[i], last = left, left
		case bidi.R, bidi.AL:
			class[i], last, rtl = right, right, true
		case bidi.EN, bidi.AN:
			class[i] = left
			if last == right {
				class[i] = number
			}
		}
		if base == 0 && (class[i] == left && p.Class() == bidi.L || class[i] == right) {
			base = class[i]
		}
	}
	if !rtl {
		return s
	}
	// Joining needs the order in which the letters are written, and may shorten the line, so it is done per stretch of letters below.
	side := func(c int) int {
		if c == number {
			return right
		}
		return c
	}
	level := make([]int, len(rs))
	for i := 0; i < len(rs); i++ {
		c := class[i]
		if c == neutral {
			before, after := base, base
			for j := i - 1; j >= 0; j-- {
				if class[j] != neutral {
					before = side(class[j])
					break
				}
			}
			for j := i + 1; j < len(rs); j++ {
				if class[j] != neutral {
					after = side(class[j])
					break
				}
			}
			c = base
			if before == after {
				c = before
			}
		}
		switch {
		case c == right:
			level[i] = 1
		case c == number || base == right:
			level[i] = 2
		}
	}
	type run struct {
		rs    []rune
		level int
	}
	var runs []run
	for i := 0; i < len(rs); {
		j := i
		for j < len(rs) && level[j] == level[i] {
			j++
		}
		part := rs[i:j]
		if level[i] == 1 {
			part = join(part)
			back := make([]rune, len(part))
			for k, r := range part {
				if m, ok := mirrored[r]; ok {
					r = m
				}
				back[len(part)-1-k] = r
			}
			part = back
		}
		runs = append(runs, run{part, level[i]})
		i = j
	}
	// What is right to left as a whole is read from its last run.
	for i := 0; i < len(runs); {
		j := i
		for j < len(runs) && runs[j].level >= 1 {
			j++
		}
		for a, b := i, j-1; a < b; a, b = a+1, b-1 {
			runs[a], runs[b] = runs[b], runs[a]
		}
		i = max(j, i+1)
	}
	var b strings.Builder
	for _, r := range runs {
		b.WriteString(string(r.rs))
	}
	return b.String()
}

// clean leaves out what cannot be drawn: control characters become a space, and what is outside the first plane (emoji) a mark.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		case r > 0xFFFF:
			return '\u25A1'
		}
		return r
	}, s)
}

// basic says whether the first font has every character. Where it has not, the line is drawn with the second one, which has many more.
func basic(s string) bool {
	for _, r := range s {
		if r > 0x17F && !strings.ContainsRune("–—‘’“”…•€", r) {
			return false
		}
	}
	return true
}
