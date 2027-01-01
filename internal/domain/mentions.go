package domain

import (
	"regexp"
	"strings"
)

// MaxNoteMentions is how many people one note may notify; more are ignored, so a note cannot page a whole tenant.
const MaxNoteMentions = 20

// NotifyMention is the kind of the notification a member gets when a note names them (C8, D188).
const NotifyMention = "mention"

// mentionPattern is "@" and an e-mail address, not inside a word or another address: Rampart knows people by e-mail,
// so "@mona@acme.example" names exactly one person where "@mona" would have to guess.
var mentionPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.@+\-])@([A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})`)

// NoteMentions returns the e-mail addresses a note mentions, lower-cased, each once, in the order they first appear,
// at most MaxNoteMentions. Whether each is a member is for the caller to check.
func NoteMentions(note string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range mentionPattern.FindAllStringSubmatch(note, -1) {
		email := strings.ToLower(m[1])
		if seen[email] {
			continue
		}
		seen[email] = true
		out = append(out, email)
		if len(out) == MaxNoteMentions {
			break
		}
	}
	return out
}
