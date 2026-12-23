package scim

import (
	"slices"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// readMembers reads the ids of members: [{"value": id}], or one of them alone.
func readMembers(v any) ([]uuid.UUID, error) {
	out := []uuid.UUID{}
	for _, one := range list(v) {
		if s, ok := one.(string); ok {
			one = map[string]any{"value": s}
		}
		m, err := object("members", one)
		if err != nil {
			return nil, err
		}
		s, _ := m["value"].(string)
		id, err := uuid.Parse(s)
		if err != nil {
			return nil, bad(invalidValue, "members: %q is not the id of a user", s)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// groupChange collects what the operations of a request come to.
type groupChange struct{ domain.SCIMGroupChange }

func without(ids, gone []uuid.UUID) []uuid.UUID {
	drop := make(map[uuid.UUID]bool, len(gone))
	for _, id := range gone {
		drop[id] = true
	}
	return slices.DeleteFunc(ids, func(id uuid.UUID) bool { return drop[id] })
}

func (g *groupChange) replace(ids []uuid.UUID) {
	g.Replace, g.Members, g.Add, g.Remove = true, ids, nil, nil
}

func (g *groupChange) add(ids []uuid.UUID) {
	g.Remove = without(g.Remove, ids)
	g.Add = append(without(g.Add, ids), ids...)
}

func (g *groupChange) remove(ids []uuid.UUID) {
	g.Add = without(g.Add, ids)
	g.Remove = append(without(g.Remove, ids), ids...)
}

func (g *groupChange) set(t target, v any, add bool) error {
	switch t.attr {
	case "displayname", "externalid", "members":
		if t.part != "" || t.filter != nil {
			return bad(invalidPath, "path: only the whole of %s can be set", t.attr)
		}
	}
	switch t.attr {
	case "displayname":
		name, err := text("displayName", v)
		if err != nil {
			return err
		}
		if name == "" {
			return bad(invalidValue, "displayName: it is required")
		}
		g.DisplayName = &name
	case "externalid":
		id, err := text("externalId", v)
		if err != nil {
			return err
		}
		g.ExternalID = &id
	case "members":
		ids, err := readMembers(v)
		if err != nil {
			return err
		}
		if add {
			g.add(ids)
		} else {
			g.replace(ids)
		}
	}
	return nil
}

func (g *groupChange) setAll(attrs map[string]any, add bool) error {
	for k, v := range attrs {
		t, ok, err := readPath(k, schemaGroup)
		if err != nil {
			return err
		}
		if !ok || t.attr == "id" || t.attr == "schemas" || t.attr == "meta" { // Okta sends the id with a new name
			continue
		}
		if err := g.set(t, v, add); err != nil {
			return err
		}
	}
	return nil
}

// wholeGroup reads the body of a POST or a PUT. As with users, what is left out is left as it is.
func wholeGroup(body map[string]any) (domain.SCIMGroupChange, error) {
	var g groupChange
	if err := wants(body, schemaGroup); err != nil {
		return g.SCIMGroupChange, err
	}
	if _, ok := body["displayname"]; !ok {
		return g.SCIMGroupChange, bad(invalidValue, "displayName: it is required")
	}
	err := g.setAll(body, false)
	return g.SCIMGroupChange, err
}

func patchGroup(ops []operation) (domain.SCIMGroupChange, error) {
	var g groupChange
	for _, o := range ops {
		if err := g.apply(o); err != nil {
			return domain.SCIMGroupChange{}, err
		}
	}
	return g.SCIMGroupChange, nil
}

func (g *groupChange) apply(o operation) error {
	if o.path == "" {
		attrs, err := object("value", o.value)
		if err != nil {
			return bad(invalidValue, "value: without a path, an object with attributes is expected")
		}
		return g.setAll(attrs, o.op == "add")
	}
	t, ok, err := readPath(o.path, schemaGroup)
	if err != nil || !ok {
		return err
	}
	if t.attr == "id" || t.attr == "schemas" || t.attr == "meta" {
		return bad(mutability, "%s is read-only", t.attr)
	}
	if o.op != "remove" {
		return g.set(t, o.value, o.op == "add")
	}
	switch t.attr {
	case "displayname":
		return bad(mutability, "displayName is required and cannot be removed")
	case "members":
	default:
		return g.set(t, nil, false)
	}
	if t.part != "" {
		return bad(invalidPath, "path: members has no part that can be removed")
	}
	if t.filter == nil {
		if o.value == nil { // everybody
			g.replace(nil)
			return nil
		}
		ids, err := readMembers(o.value) // how Entra ID takes people out
		if err != nil {
			return err
		}
		g.remove(ids)
		return nil
	}
	ids, err := t.memberIDs()
	if err != nil {
		return err
	}
	g.remove(ids)
	return nil
}

// memberIDs reads members[value eq "id"].
func (t *target) memberIDs() ([]uuid.UUID, error) {
	name := t.filter.word()
	if a, _ := attribute(name, schemaGroup); a != "value" {
		return nil, bad(invalidFilter, "path: a member is found by value")
	}
	v, err := t.filter.comparison(name)
	if err != nil {
		return nil, err
	}
	if !t.filter.take(']') {
		return nil, bad(invalidPath, "path: ] is missing")
	}
	if err := t.end(); err != nil {
		return nil, err
	}
	if t.part != "" {
		return nil, bad(invalidPath, "path: members has no part that can be removed")
	}
	return readMembers(v)
}
