package scim

import (
	"encoding/json"
	"strings"
	"unicode"

	"rampart/internal/domain"
)

// Filters (RFC 7644 section 3.4.2.2). Read here: comparisons with eq, joined by and, on the attributes a provider looks people and
// groups up by. Anything else is refused as invalidFilter, so that no provider takes an answer to another question for its own.

const maxFilter = 4096

type scanner struct {
	in  string
	pos int
}

func (s *scanner) space() {
	for s.pos < len(s.in) && s.in[s.pos] == ' ' {
		s.pos++
	}
}

func (s *scanner) done() bool { s.space(); return s.pos >= len(s.in) }

func (s *scanner) take(c byte) bool {
	s.space()
	if s.pos < len(s.in) && s.in[s.pos] == c {
		s.pos++
		return true
	}
	return false
}

// word is a name or an operator: letters, digits and the signs of a path or a URN.
func (s *scanner) word() string {
	s.space()
	start := s.pos
	for s.pos < len(s.in) {
		c := rune(s.in[s.pos])
		if c > unicode.MaxASCII || (!unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("$-_.:", c)) {
			break
		}
		s.pos++
	}
	return s.in[start:s.pos]
}

// value is a JSON string, true or false.
func (s *scanner) value() (any, error) {
	s.space()
	if s.pos < len(s.in) && s.in[s.pos] == '"' {
		for i := s.pos + 1; i < len(s.in); i++ {
			switch s.in[i] {
			case '\\':
				i++
			case '"':
				var out string
				if err := json.Unmarshal([]byte(s.in[s.pos:i+1]), &out); err != nil {
					return nil, bad(invalidFilter, "filter: the text in quotes cannot be read")
				}
				s.pos = i + 1
				return out, nil
			}
		}
		return nil, bad(invalidFilter, "filter: a quote is not closed")
	}
	switch w := s.word(); strings.ToLower(w) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return nil, bad(invalidFilter, "filter: a value is text in double quotes, true or false")
}

// comparison reads `eq value` after the name of an attribute.
func (s *scanner) comparison(name string) (any, error) {
	if op := s.word(); !strings.EqualFold(op, "eq") {
		return nil, bad(invalidFilter, "filter: %s: only eq is supported, not %q", name, op)
	}
	return s.value()
}

func (s *scanner) and() (bool, error) {
	if s.done() {
		return false, nil
	}
	if w := s.word(); !strings.EqualFold(w, "and") {
		return false, bad(invalidFilter, "filter: only and joins comparisons")
	}
	return true, nil
}

// parseFilter reads the filter parameter of a list of users or groups.
func parseFilter(in, schema string) ([]domain.SCIMCondition, error) {
	if len(in) > maxFilter {
		return nil, bad(invalidFilter, "filter: longer than %d characters", maxFilter)
	}
	s := &scanner{in: in}
	var out []domain.SCIMCondition
	for more := !s.done(); more; {
		name := s.word()
		attr, ok := attribute(name, schema)
		if !ok || attr == "" {
			return nil, bad(invalidFilter, "filter: %q is not an attribute that can be compared", name)
		}
		if attr == "emails" && schema == schemaUser && s.take('[') {
			c, err := s.emailCondition()
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		} else {
			v, err := s.comparison(name)
			if err != nil {
				return nil, err
			}
			c, err := condition(name, attr, schema, v)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		var err error
		if more, err = s.and(); err != nil {
			return nil, err
		}
	}
	if in != "" && len(out) == 0 {
		return nil, bad(invalidFilter, "filter: it is empty")
	}
	return out, nil
}

func condition(name, attr, schema string, v any) (domain.SCIMCondition, error) {
	c := domain.SCIMCondition{Attribute: attr}
	user := schema == schemaUser
	switch {
	case attr == "active" && user:
		b, err := truth(name, v)
		if err != nil {
			return c, bad(invalidFilter, "filter: active is compared with true or false")
		}
		c.Bool = b
		return c, nil
	case attr == "id", attr == "externalid", attr == "displayname", attr == "username" && user:
	case (attr == "emails" || attr == "emails.value") && user:
		c.Attribute = "emails"
	case (attr == "members" || attr == "members.value") && !user:
		c.Attribute = "members"
	default:
		return c, bad(invalidFilter, "filter: %q is not an attribute that can be compared", name)
	}
	t, ok := v.(string)
	if !ok || strings.ContainsRune(t, 0) {
		return c, bad(invalidFilter, "filter: %s is compared with text", name)
	}
	c.Value = t
	return c, nil
}

// emailCondition reads what is in emails[…]: a value, and maybe a type.
func (s *scanner) emailCondition() (domain.SCIMCondition, error) {
	c := domain.SCIMCondition{Attribute: "emails"}
	m, err := s.emailMatch()
	if err != nil {
		return c, err
	}
	if m.value == nil || m.primary != nil {
		return c, bad(invalidFilter, "filter: emails[…] needs a value, and may have a type")
	}
	c.Value = *m.value
	if m.kind != nil {
		c.HasEmailType = true
		c.EmailType = *m.kind
	}
	return c, nil
}

// emailMatch picks addresses of one person. What is nil does not matter.
type emailMatch struct {
	value, kind *string
	primary     *bool
}

func (m emailMatch) of(e domain.SCIMEmail) bool {
	return (m.value == nil || strings.EqualFold(*m.value, e.Value)) && (m.kind == nil || strings.EqualFold(*m.kind, e.Type)) && (m.primary == nil || *m.primary == e.Primary)
}

// emailMatch reads up to and with the closing bracket.
func (s *scanner) emailMatch() (emailMatch, error) {
	var m emailMatch
	for {
		name := s.word()
		v, err := s.comparison(name)
		if err != nil {
			return m, err
		}
		t, isText := v.(string)
		switch attr := strings.ToLower(name); {
		case attr == "value" && isText && m.value == nil && !strings.ContainsRune(t, 0):
			m.value = &t
		case attr == "type" && isText && m.kind == nil && !strings.ContainsRune(t, 0):
			m.kind = &t
		case attr == "primary" && m.primary == nil:
			b, err := truth(name, v)
			if err != nil {
				return m, bad(invalidFilter, "filter: primary is compared with true or false")
			}
			m.primary = &b
		default:
			return m, bad(invalidFilter, "filter: an address is found by value, type and primary, each once")
		}
		if s.take(']') {
			return m, nil
		}
		more, err := s.and()
		if err != nil {
			return m, err
		}
		if !more {
			return m, bad(invalidFilter, "filter: ] is missing")
		}
	}
}
