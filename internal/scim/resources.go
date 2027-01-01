package scim

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// selection is what the parameters attributes and excludedAttributes leave of a resource (RFC 7644 section 3.9).
type selection struct {
	only, without []string
	asked         bool // attributes was given
}

func readSelection(r *http.Request) selection {
	names := func(param string) []string {
		var out []string
		for _, n := range strings.Split(r.URL.Query().Get(param), ",") {
			for _, schema := range []string{schemaUser, schemaGroup} {
				n, _ = attribute(n, schema)
			}
			if n != "" {
				out = append(out, n)
			}
		}
		return out
	}
	s := selection{only: names("attributes"), without: names("excludedAttributes")}
	s.asked = len(s.only) > 0
	return s
}

// shows says whether an attribute (or any of its subattributes) is in the answer.
func (s selection) shows(name string) bool {
	name = strings.ToLower(name)
	if name == "id" || name == "schemas" { // always returned
		return true
	}
	if s.asked {
		return slices.ContainsFunc(s.only, func(o string) bool { return o == name || strings.HasPrefix(o, name+".") })
	}
	return !slices.Contains(s.without, name)
}

func (s selection) showsSub(parent, sub string) bool {
	parent = strings.ToLower(parent)
	sub = strings.ToLower(sub)
	full := parent + "." + sub
	if s.asked {
		if slices.Contains(s.only, parent) {
			return true
		}
		return slices.Contains(s.only, full)
	}
	if slices.Contains(s.without, parent) {
		return false
	}
	return !slices.Contains(s.without, full)
}

func (s selection) hasSubFilter(parent string) bool {
	prefix := strings.ToLower(parent) + "."
	if s.asked {
		return slices.ContainsFunc(s.only, func(o string) bool { return strings.HasPrefix(o, prefix) }) &&
			!slices.Contains(s.only, strings.ToLower(parent))
	}
	return slices.ContainsFunc(s.without, func(o string) bool { return strings.HasPrefix(o, prefix) })
}

func (s selection) projectObject(parent string, obj map[string]any) map[string]any {
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		if s.showsSub(parent, k) {
			out[k] = v
		}
	}
	return out
}

func (s selection) of(m map[string]any) map[string]any {
	for k, v := range m {
		if !s.shows(k) {
			delete(m, k)
			continue
		}
		lk := strings.ToLower(k)
		if !s.hasSubFilter(lk) {
			continue
		}
		switch lk {
		case "name":
			if nm, ok := v.(domain.SCIMName); ok {
				raw := map[string]any{}
				if nm.Formatted != "" {
					raw["formatted"] = nm.Formatted
				}
				if nm.FamilyName != "" {
					raw["familyName"] = nm.FamilyName
				}
				if nm.GivenName != "" {
					raw["givenName"] = nm.GivenName
				}
				proj := s.projectObject("name", raw)
				if len(proj) == 0 {
					delete(m, k)
				} else {
					m[k] = proj
				}
			}
		case "emails":
			if es, ok := v.([]domain.SCIMEmail); ok {
				out := make([]map[string]any, 0, len(es))
				for _, e := range es {
					raw := map[string]any{}
					if e.Value != "" {
						raw["value"] = e.Value
					}
					if e.Type != "" {
						raw["type"] = e.Type
					}
					if e.Primary {
						raw["primary"] = e.Primary
					}
					if proj := s.projectObject("emails", raw); len(proj) > 0 {
						out = append(out, proj)
					}
				}
				if len(out) == 0 {
					delete(m, k)
				} else {
					m[k] = out
				}
			}
		case "members":
			if ms, ok := v.([]map[string]any); ok {
				out := make([]map[string]any, 0, len(ms))
				for _, mem := range ms {
					if proj := s.projectObject("members", mem); len(proj) > 0 {
						out = append(out, proj)
					}
				}
				if len(out) == 0 {
					delete(m, k)
				} else {
					m[k] = out
				}
			}
		}
	}
	return m
}

func (q *request) meta(kind string, id uuid.UUID, created, updated time.Time) map[string]any {
	return map[string]any{
		"resourceType": kind, "created": created.UTC().Format(time.RFC3339Nano), "lastModified": updated.UTC().Format(time.RFC3339Nano),
		"location": q.location(kind, id),
	}
}

func (q *request) location(kind string, id uuid.UUID) string {
	return q.base + "/" + kind + "s/" + id.String()
}

type users struct{ *request }

func (q users) show(u domain.SCIMUser) any {
	m := map[string]any{
		"schemas": []string{schemaUser}, "id": u.ID, "userName": u.UserName, "active": u.Active,
		"meta": q.meta("User", u.ID, u.CreatedAt, u.UpdatedAt),
	}
	if u.ExternalID != "" {
		m["externalId"] = u.ExternalID
	}
	if u.DisplayName != "" {
		m["displayName"] = u.DisplayName
	}
	if u.Name != (domain.SCIMName{}) {
		m["name"] = u.Name
	}
	if len(u.Emails) > 0 {
		m["emails"] = u.Emails
	}
	return q.pick.of(m)
}

func (q users) page(filter string, offset, limit int) ([]any, int, error) {
	conds, err := parseFilter(filter, schemaUser)
	if err != nil {
		return nil, 0, err
	}
	found, total, err := q.h.Store.ListSCIMUsers(q.Context(), q.conn, conds, offset, limit)
	out := make([]any, len(found))
	for i, u := range found {
		out[i] = q.show(u)
	}
	return out, total, err
}

func (q users) get(id uuid.UUID) (any, error) {
	u, err := q.h.Store.GetSCIMUser(q.Context(), q.conn, id)
	if err != nil {
		return nil, err
	}
	return q.show(*u), nil
}

func (q users) create(body map[string]any) (any, string, error) {
	u, err := newUser(body)
	if err != nil {
		return nil, "", err
	}
	if err := q.h.Store.CreateSCIMUser(q.Context(), q.conn, &u); err != nil {
		return nil, "", err
	}
	q.audit("scim.user.create", u.ID, map[string]any{"user_name": u.UserName, "active": u.Active})
	return q.show(u), q.location("User", u.ID), nil
}

// change updates a user and says in the audit log what it was about.
func (q users) change(id uuid.UUID, apply func(*domain.SCIMUser) error) (any, error) {
	var was bool
	u, changed, err := q.h.Store.UpdateSCIMUser(q.Context(), q.conn, id, func(u *domain.SCIMUser) error {
		was = u.Active
		return apply(u)
	})
	if err != nil {
		return nil, err
	}
	if changed {
		action := "scim.user.update"
		if was && !u.Active {
			action = "scim.user.deactivate"
		} else if !was && u.Active {
			action = "scim.user.activate"
		}
		q.audit(action, id, map[string]any{"user_name": u.UserName, "active": u.Active})
	}
	return q.show(*u), nil
}

func (q users) replace(id uuid.UUID, body map[string]any) (any, error) {
	return q.change(id, func(u *domain.SCIMUser) error { return putUser(u, body) })
}

func (q users) patch(id uuid.UUID, ops []operation) (int, any, error) {
	out, err := q.change(id, func(u *domain.SCIMUser) error { return patchUser(u, ops) })
	return http.StatusOK, out, err
}

func (q users) remove(id uuid.UUID) error {
	u, err := q.h.Store.DeleteSCIMUser(q.Context(), q.conn, id)
	if err != nil {
		return err
	}
	q.audit("scim.user.delete", id, map[string]any{"user_name": u.UserName})
	return nil
}

type groups struct{ *request }

func (q groups) show(g domain.SCIMGroup) any {
	m := map[string]any{
		"schemas": []string{schemaGroup}, "id": g.ID, "displayName": g.DisplayName,
		"meta": q.meta("Group", g.ID, g.CreatedAt, g.UpdatedAt),
	}
	if g.ExternalID != "" {
		m["externalId"] = g.ExternalID
	}
	if g.Members != nil {
		members := make([]map[string]any, len(g.Members))
		for i, p := range g.Members {
			members[i] = map[string]any{"value": p.ID, "display": p.Display, "type": "User", "$ref": q.location("User", p.ID)}
		}
		m["members"] = members
	}
	return q.pick.of(m)
}

func (q groups) page(filter string, offset, limit int) ([]any, int, error) {
	conds, err := parseFilter(filter, schemaGroup)
	if err != nil {
		return nil, 0, err
	}
	found, total, err := q.h.Store.ListSCIMGroups(q.Context(), q.conn, conds, offset, limit, q.pick.shows("members"))
	out := make([]any, len(found))
	for i, g := range found {
		out[i] = q.show(g)
	}
	return out, total, err
}

func (q groups) get(id uuid.UUID) (any, error) {
	g, err := q.h.Store.GetSCIMGroup(q.Context(), q.conn, id, q.pick.shows("members"))
	if err != nil {
		return nil, err
	}
	return q.show(*g), nil
}

func (q groups) create(body map[string]any) (any, string, error) {
	c, err := wholeGroup(body)
	if err != nil {
		return nil, "", err
	}
	external := ""
	if c.ExternalID != nil {
		external = *c.ExternalID
	}
	g, err := q.h.Store.CreateSCIMGroup(q.Context(), q.conn, *c.DisplayName, external, append(c.Members, c.Add...))
	if err != nil {
		return nil, "", err
	}
	q.audit("scim.group.create", g.ID, map[string]any{"group": g.DisplayName, "members": len(g.Members)})
	return q.show(*g), q.location("Group", g.ID), nil
}

func (q groups) applyChange(id uuid.UUID, c domain.SCIMGroupChange) (*domain.SCIMGroup, error) {
	g, changed, err := q.h.Store.UpdateSCIMGroup(q.Context(), q.conn, id, c)
	if err != nil {
		return nil, err
	}
	if changed {
		q.audit("scim.group.update", id, map[string]any{"group": g.DisplayName, "members": len(g.Members)})
	}
	return g, nil
}

func (q groups) replace(id uuid.UUID, body map[string]any) (any, error) {
	c, err := wholeGroup(body)
	if err != nil {
		return nil, err
	}
	g, err := q.applyChange(id, c)
	if err != nil {
		return nil, err
	}
	return q.show(*g), nil
}

// patch answers without the group, which may have thousands of members, unless the provider asks for attributes.
func (q groups) patch(id uuid.UUID, ops []operation) (int, any, error) {
	c, err := patchGroup(ops)
	if err != nil {
		return 0, nil, err
	}
	g, err := q.applyChange(id, c)
	if err != nil {
		return 0, nil, err
	}
	if q.pick.asked {
		return http.StatusOK, q.show(*g), nil
	}
	return http.StatusNoContent, nil, nil
}

func (q groups) remove(id uuid.UUID) error {
	g, err := q.h.Store.DeleteSCIMGroup(q.Context(), q.conn, id)
	if err != nil {
		return err
	}
	q.audit("scim.group.delete", id, map[string]any{"group": g.DisplayName})
	return nil
}
