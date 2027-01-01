package license

import (
	"errors"
	"strings"
)

// node is an SPDX expression as a tree. go-spdx validates and normalises an expression but does not export its tree,
// so this reads the canonical string go-spdx returns (upper-case AND, OR, WITH; parentheses only where precedence
// needs them) back into one. It is never given a string go-spdx has not accepted.
type node struct {
	op       string // "AND", "OR", or "" for a licence
	children []*node
	license  string // the licence id or reference, "+" kept, the WITH exception left out
}

// in says whether the node is in the group whose lower-cased ids are set (see Result.Groups for the rule).
func (n *node) in(set map[string]bool) bool {
	switch n.op {
	case "AND":
		for _, c := range n.children {
			if c.in(set) {
				return true
			}
		}
		return false
	case "OR":
		for _, c := range n.children {
			if !c.in(set) {
				return false
			}
		}
		return true
	default:
		return set[strings.ToLower(n.license)]
	}
}

// collect adds the SPDX list ids the expression names to ids. "X+" is recorded as X unless "X+" is itself an id of
// the list (as the deprecated GPL-2.0+ is).
func (n *node) collect(ids map[string]bool) {
	if n.op != "" {
		for _, c := range n.children {
			c.collect(ids)
		}
		return
	}
	if canon, ok := IsKnownID(n.license); ok {
		ids[canon] = true
		return
	}
	if base, plus := strings.CutSuffix(n.license, "+"); plus {
		if canon, ok := IsKnownID(base); ok {
			ids[canon] = true
		}
	}
}

func tokenize(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	return strings.Fields(s)
}

type reader struct {
	toks []string
	pos  int
}

func (r *reader) peek() string {
	if r.pos < len(r.toks) {
		return r.toks[r.pos]
	}
	return ""
}

func (r *reader) next() string {
	t := r.peek()
	r.pos++
	return t
}

var errSyntax = errors.New("license: not a canonical SPDX expression")

func parseCanonical(s string) (*node, error) {
	r := &reader{toks: tokenize(s)}
	n, err := r.or()
	if err != nil {
		return nil, err
	}
	if r.pos != len(r.toks) {
		return nil, errSyntax
	}
	return n, nil
}

// or := and ("OR" and)*   (OR binds less tightly than AND, as the SPDX specification orders them)
func (r *reader) or() (*node, error) {
	return r.list("OR", r.and)
}

// and := atom ("AND" atom)*
func (r *reader) and() (*node, error) {
	return r.list("AND", r.atom)
}

func (r *reader) list(op string, sub func() (*node, error)) (*node, error) {
	first, err := sub()
	if err != nil {
		return nil, err
	}
	kids := []*node{first}
	for r.peek() == op {
		r.next()
		k, err := sub()
		if err != nil {
			return nil, err
		}
		kids = append(kids, k)
	}
	if len(kids) == 1 {
		return first, nil
	}
	return &node{op: op, children: kids}, nil
}

// atom := "(" or ")" | licence ["WITH" exception]
func (r *reader) atom() (*node, error) {
	switch t := r.next(); t {
	case "(":
		n, err := r.or()
		if err != nil {
			return nil, err
		}
		if r.next() != ")" {
			return nil, errSyntax
		}
		return n, nil
	case "", ")", "AND", "OR", "WITH":
		return nil, errSyntax
	default:
		if r.peek() == "WITH" {
			r.next()
			if exc := r.next(); exc == "" || exc == "(" || exc == ")" {
				return nil, errSyntax
			}
		}
		return &node{license: t}, nil
	}
}
