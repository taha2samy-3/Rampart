package scim

import (
	"slices"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// readMembers reads the ids of members: [{"value": id}], or one of them alone.
func readMembers(v any) ([]uuid.UUID, error) {
	items := list(v)
	out := make([]uuid.UUID, 0, len(items))
	seen := make(map[uuid.UUID]struct{}, len(items))
	for _, one := range items {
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
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out, nil
}

// groupChange collects what the operations of a request come to.
type groupChange struct {
	domain.SCIMGroupChange
	addSet    map[uuid.UUID]struct{}
	removeSet map[uuid.UUID]struct{}
}

func (g *groupChange) replace(ids []uuid.UUID) {
	g.Replace, g.Members, g.Add, g.Remove = true, ids, nil, nil
	g.addSet, g.removeSet = nil, nil
}

func (g *groupChange) add(ids []uuid.UUID) {
	if g.addSet == nil {
		g.addSet = make(map[uuid.UUID]struct{}, len(ids))
	}
	for _, id := range ids {
		if g.removeSet != nil {
			delete(g.removeSet, id)
		}
		if _, ok := g.addSet[id]; !ok {
			g.addSet[id] = struct{}{}
			g.Add = append(g.Add, id)
		}
	}
	if g.removeSet != nil {
		g.Remove = slices.DeleteFunc(g.Remove, func(id uuid.UUID) bool {
			_, stillRemoved := g.removeSet[id]
			return !stillRemoved
		})
	}
}

func (g *groupChange) remove(ids []uuid.UUID) {
	if g.removeSet == nil {
		g.removeSet = make(map[uuid.UUID]struct{}, len(ids))
	}
	for _, id := range ids {
		if g.addSet != nil {
			delete(g.addSet, id)
		}
		if _, ok := g.removeSet[id]; !ok {
			g.removeSet[id] = struct{}{}
			g.Remove = append(g.Remove, id)
		}
	}
	if g.addSet != nil {
		g.Add = slices.DeleteFunc(g.Add, func(id uuid.UUID) bool {
			_, stillAdded := g.addSet[id]
			return !stillAdded
		})
	}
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
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		t, ok, err := readPath(k, schemaGroup)
		if err != nil {
			return err
		}
		if !ok || t.attr == "id" || t.attr == "schemas" || t.attr == "meta" { // Okta sends the id with a new name
			continue
		}
		logical := t.attr
		if t.part != "" {
			logical += "." + t.part
		}
		if t.filter == nil {
			if _, dup := seen[logical]; dup {
				return bad(invalidSyntax, "duplicate attribute %q", logical)
			}
			seen[logical] = struct{}{}
		}
		if err := g.set(t, attrs[k], add); err != nil {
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
		if _, okQual := body[strings.ToLower(schemaGroup)+":displayname"]; !okQual {
			return g.SCIMGroupChange, bad(invalidValue, "displayName: it is required")
		}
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
