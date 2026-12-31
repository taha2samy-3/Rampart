package connectors

import (
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

func units(s string) int { return len(utf16.Encode([]rune(s))) }

// A platform refuses a title of two lines or of more than 255 characters, and the ticket would be given up for it.
func TestTicketTitle(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"as it is", "SQL injection in /login", "SQL injection in /login"},
		{"several lines", "SQL injection\r\n  in\t/login\n", "SQL injection in /login"},
		{"control characters", "a\x00b\x1bc\x7fd", "a b c d"},
		{"nothing", " \n ", "Finding without a title"},
		{"just short enough", strings.Repeat("a", 255), strings.Repeat("a", 255)},
		{"one too long", strings.Repeat("a", 256), strings.Repeat("a", 254) + "…"},
		{"no space before the ellipsis", strings.Repeat("a", 253) + " bcd", strings.Repeat("a", 253) + "…"},
		{"characters of two units", strings.Repeat("😀", 128), strings.Repeat("😀", 127) + "…"},
		{"other scripts", strings.Repeat("ثغرة ", 60), strings.TrimSpace(strings.Repeat("ثغرة ", 50)+"ثغرة") + "…"},
	} {
		got := ticketTitle(c.in)
		if got != c.want {
			t.Errorf("%s: %q (%d), expected %q (%d)", c.name, got, units(got), c.want, units(c.want))
		}
		if units(got) > maxTicketTitle || !utf8.ValidString(got) {
			t.Errorf("%s: %d units, valid %v", c.name, units(got), utf8.ValidString(got))
		}
	}
}

func FuzzTicketTitle(f *testing.F) {
	f.Add("a")
	f.Add(strings.Repeat("😀", 200) + "\n\xff")
	f.Fuzz(func(t *testing.T, s string) {
		got := ticketTitle(s)
		if units(got) > maxTicketTitle || got == "" || strings.ContainsAny(got, "\r\n\t\x00") || got != strings.TrimSpace(got) {
			t.Fatalf("%q gives %q", s, got)
		}
		if again := ticketTitle(got); again != got {
			t.Fatalf("not stable: %q, then %q", got, again)
		}
	})
}

func TestTicketText(t *testing.T) {
	if ticketText(nil) != nil {
		t.Fatal("nothing stays nothing")
	}
	short := &domain.Finding{Title: "RCE", Description: "d"}
	if ticketText(short) != short {
		t.Fatal("a good title is left alone")
	}
	lines := &domain.Finding{Title: "RCE\nin x", Description: "d"}
	if got := ticketText(lines); got.Title != "RCE in x" || got.Description != "d" || lines.Title != "RCE\nin x" {
		t.Fatalf("only the line break goes, and the finding itself is not touched: %+v", got)
	}
	long := &domain.Finding{Title: strings.Repeat("long ", 100), Description: "what it is"}
	got := ticketText(long)
	if units(got.Title) > maxTicketTitle || !strings.HasPrefix(got.Description, strings.TrimSpace(long.Title)+"\n\n") || !strings.HasSuffix(got.Description, "what it is") {
		t.Fatalf("a title that was cut stands in full in the description: %q %q", got.Title, got.Description)
	}
}

// The link in a ticket leads to what the ticket is about.
func TestFindingLink(t *testing.T) {
	id := uuid.MustParse("01931f6a-0000-7000-8000-000000000001")
	for _, c := range []struct{ name, url, tenant, notice, want string }{
		{"finding", "https://r.example", "acme", "", "https://r.example/t/acme/findings/" + id.String()},
		{"group", "https://r.example", "acme", groupNotice, "https://r.example/t/acme/workflow?tab=groups&sel=" + id.String()},
		{"attestation", "https://r.example", "acme", "attestation-renewal", "https://r.example/t/acme/compliance"},
		{"no address", "", "acme", "", ""},
		{"no tenant", "https://r.example", "", "", ""},
	} {
		if got := findingLink(c.url, c.tenant, &domain.Finding{ID: id, Notice: c.notice}); got != c.want {
			t.Errorf("%s: %q, expected %q", c.name, got, c.want)
		}
	}
	if got := findingLink("https://r.example", "acme", &domain.Finding{Notice: groupNotice}); got != "https://r.example/t/acme/workflow?tab=groups" {
		t.Errorf("several findings without a group: %q", got)
	}
	if got := findingLink("https://r.example", "acme", nil); got != "" {
		t.Errorf("nothing: %q", got)
	}
}
