package scim

import (
	"strings"
)

// operation is one change of a PATCH request (RFC 7644 section 3.5.2).
type operation struct {
	op    string // add, replace, remove
	path  string
	value any
	has   bool // a value was sent, maybe null
}

const maxOperations = 1000

func operations(body map[string]any) ([]operation, error) {
	if err := wants(body, schemaPatch); err != nil {
		return nil, err
	}
	raw, ok := body["operations"].([]any)
	if !ok || len(raw) == 0 {
		return nil, bad(invalidSyntax, "Operations: at least one is expected")
	}
	if len(raw) > maxOperations {
		return nil, bad(invalidSyntax, "Operations: more than %d in one request", maxOperations)
	}
	out := make([]operation, 0, len(raw))
	for _, r := range raw {
		m, err := object("Operations", r)
		if err != nil {
			return nil, err
		}
		name, _ := m["op"].(string)
		o := operation{op: strings.ToLower(name)} // Entra ID sends "Add", "Replace", "Remove"
		if o.op != "add" && o.op != "replace" && o.op != "remove" {
			return nil, bad(invalidSyntax, "Operations: op is add, replace or remove, not %q", name)
		}
		switch p := m["path"].(type) {
		case nil:
		case string:
			o.path = strings.TrimSpace(p)
		default:
			return nil, bad(invalidPath, "Operations: path is text")
		}
		o.value, o.has = m["value"]
		if o.op == "remove" && o.path == "" {
			return nil, bad(noTarget, "Operations: remove needs a path")
		}
		if o.op != "remove" && !o.has {
			return nil, bad(invalidValue, "Operations: %s needs a value", o.op)
		}
		out = append(out, o)
	}
	return out, nil
}

// target is where an operation acts: an attribute, maybe with a filter in brackets and a part after it.
type target struct {
	attr   string
	filter *scanner // at the first character in the brackets; nil without brackets
	part   string
}

// readPath splits a path. ok is false for an attribute of a schema that is not kept here.
func readPath(path, schema string) (t target, ok bool, err error) {
	s := &scanner{in: path}
	name := s.word()
	t.attr, ok = attribute(name, schema)
	if t.attr == "" {
		return t, false, bad(invalidPath, "path: %q cannot be read", path)
	}
	if s.done() {
		if a, part, cut := strings.Cut(t.attr, "."); cut && ok {
			t.attr, t.part = a, part
		}
		return t, ok, nil
	}
	if !s.take('[') {
		return t, false, bad(invalidPath, "path: %q cannot be read", path)
	}
	t.filter = &scanner{in: path, pos: s.pos}
	return t, ok, nil
}

// end reads what follows the closing bracket: nothing, or .part.
func (t *target) end() error {
	rest := strings.TrimSpace(t.filter.in[t.filter.pos:])
	if rest == "" {
		return nil
	}
	if !strings.HasPrefix(rest, ".") || len(rest) == 1 {
		return bad(invalidPath, "path: %q cannot be read", t.filter.in)
	}
	t.part = strings.ToLower(rest[1:])
	return nil
}
