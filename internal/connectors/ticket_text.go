package connectors

import (
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// maxTicketTitle is how long the title of a ticket may be. Jira takes 255 characters and GitHub 256.
const maxTicketTitle = 255

// ticketText gives the finding as a ticket shows it: the title on one line and short enough, because a platform refuses one that is not. A
// title that had to be cut stands in full at the top of the description.
func ticketText(f *domain.Finding) *domain.Finding {
	if f == nil {
		return nil
	}
	title := ticketTitle(f.Title)
	if title == f.Title {
		return f
	}
	out := *f
	out.Title = title
	if strings.HasSuffix(title, "…") {
		out.Description = strings.TrimSpace(strings.Join(strings.Fields(f.Title), " ") + "\n\n" + f.Description)
	}
	return &out
}

func ticketTitle(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
	if s == "" {
		return "Finding without a title"
	}
	if len(utf16.Encode([]rune(s))) <= maxTicketTitle {
		return s
	}
	n, end := 1, 0 // one for the ellipsis
	for i, r := range s {
		w := max(utf16.RuneLen(r), 1)
		if n+w > maxTicketTitle {
			break
		}
		n, end = n+w, i+len(string(r))
	}
	return strings.TrimSpace(s[:end]) + "…"
}

// groupNotice marks the issue of a finding group or of several findings (GroupIssue): it is no finding of its own.
const groupNotice = "finding-group"

func ticketKind(f *domain.Finding) string {
	switch f.Notice {
	case "attestation-renewal":
		return "attestation"
	case groupNotice:
		return "group"
	}
	return "finding"
}

// findingLink is the page in Rampart that a ticket leads to.
func findingLink(publicURL, tenantSlug string, f *domain.Finding) string {
	if publicURL == "" || tenantSlug == "" || f == nil {
		return ""
	}
	base := fmt.Sprintf("%s/t/%s", publicURL, tenantSlug)
	switch ticketKind(f) {
	case "group":
		if f.ID == uuid.Nil {
			return base + "/workflow?tab=groups"
		}
		return base + "/workflow?tab=groups&sel=" + f.ID.String()
	case "attestation":
		return base + "/compliance"
	}
	return base + "/findings/" + f.ID.String()
}
