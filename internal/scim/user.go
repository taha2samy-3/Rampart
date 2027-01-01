package scim

import (
	"slices"
	"strings"

	"rampart/internal/domain"
)

// newUser reads a user from the body of a POST.
func newUser(body map[string]any) (domain.SCIMUser, error) {
	u := domain.SCIMUser{Active: true}
	return u, putUser(&u, body)
}

// putUser applies a whole user. An attribute the provider leaves out is left as it is, and null or [] empties it (RFC 7644
// section 3.5.1 leaves this to the server): a request that does not speak of active never switches anybody on.
func putUser(u *domain.SCIMUser, body map[string]any) error {
	if err := wants(body, schemaUser); err != nil {
		return err
	}
	if _, ok := body["username"]; !ok {
		if _, okQual := body[strings.ToLower(schemaUser)+":username"]; !okQual {
			return bad(invalidValue, "userName: it is required")
		}
	}
	return setUserAttributes(u, body, false)
}

// setUserAttributes sets every attribute of an object. A key may be a path: "name.givenName", or a name with the URN of the schema.
func setUserAttributes(u *domain.SCIMUser, attrs map[string]any, add bool) error {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys) // the same request always gives the same result
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		t, ok, err := readPath(k, schemaUser)
		if err != nil {
			return err
		}
		if !ok || t.attr == "id" || t.attr == "schemas" || t.attr == "meta" { // of another schema, or read-only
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
		if err := setUser(u, t, attrs[k], add); err != nil {
			return err
		}
	}
	return nil
}

// setUser sets one attribute. An attribute that is not kept here is passed over: providers send what they have.
func setUser(u *domain.SCIMUser, t target, v any, add bool) (err error) {
	switch t.attr {
	case "username", "externalid", "displayname", "active":
		if t.part != "" || t.filter != nil {
			return bad(invalidPath, "path: %s is one value, without parts", t.attr)
		}
	case "name":
		if t.filter != nil {
			return bad(invalidPath, "path: name has nothing to choose from")
		}
	}
	switch t.attr {
	case "username":
		name, err := text("userName", v)
		if err != nil {
			return err
		}
		if name == "" {
			return bad(invalidValue, "userName: it is required")
		}
		u.UserName = name
	case "externalid":
		u.ExternalID, err = text("externalId", v)
	case "displayname":
		u.DisplayName, err = text("displayName", v)
	case "active":
		var on bool
		if on, err = truth("active", v); err == nil {
			u.Active = on
		}
	case "name":
		return setName(u, t.part, v)
	case "emails":
		return setEmails(u, t, v, add)
	}
	return err
}

func setName(u *domain.SCIMUser, part string, v any) error {
	if part == "" {
		if v == nil {
			u.Name = domain.SCIMName{}
			return nil
		}
		m, err := object("name", v)
		if err != nil {
			return err
		}
		for k, v := range m {
			if err := setName(u, k, v); err != nil {
				return err
			}
		}
		return nil
	}
	s, err := text("name."+part, v)
	if err != nil {
		return err
	}
	switch part {
	case "formatted":
		u.Name.Formatted = s
	case "givenname":
		u.Name.GivenName = s
	case "familyname":
		u.Name.FamilyName = s
	}
	return nil
}

func readEmail(v any) (domain.SCIMEmail, error) {
	var e domain.SCIMEmail
	if s, ok := v.(string); ok {
		v = map[string]any{"value": s}
	}
	m, err := object("emails", v)
	if err != nil {
		return e, err
	}
	return e, setEmail(&e, m)
}

func setEmail(e *domain.SCIMEmail, m map[string]any) error {
	for k, v := range m {
		var err error
		switch k {
		case "value":
			if e.Value, err = text("emails.value", v); err == nil && e.Value == "" {
				err = bad(invalidValue, "emails.value: an address is expected")
			}
		case "type":
			e.Type, err = text("emails.type", v)
		case "primary":
			e.Primary, err = truth("emails.primary", v)
		}
		if err != nil {
			return err
		}
	}
	if e.Value == "" {
		return bad(invalidValue, "emails.value: an address is expected")
	}
	return nil
}

// addEmail adds an address, unless it is there already with this type. Only one is the primary one.
func addEmail(u *domain.SCIMUser, e domain.SCIMEmail) {
	at := slices.IndexFunc(u.Emails, func(o domain.SCIMEmail) bool {
		return strings.EqualFold(o.Value, e.Value) && strings.EqualFold(o.Type, e.Type)
	})
	if at < 0 {
		at = len(u.Emails)
		u.Emails = append(u.Emails, e)
	} else if e.Primary {
		u.Emails[at].Primary = true
	}
	if e.Primary {
		onlyPrimary(u, at)
	}
}

func onlyPrimary(u *domain.SCIMUser, at int) {
	for i := range u.Emails {
		u.Emails[i].Primary = i == at
	}
}

func setEmails(u *domain.SCIMUser, t target, v any, add bool) error {
	if t.filter == nil {
		if t.part != "" {
			return bad(invalidPath, "path: say which address, like emails[type eq \"work\"].%s", t.part)
		}
		var next []domain.SCIMEmail
		seen := make(map[string]int, maxEmails)
		primaryIdx := -1
		if add {
			next = make([]domain.SCIMEmail, len(u.Emails))
			copy(next, u.Emails)
			for i, existing := range next {
				seen[strings.ToLower(existing.Value)+"\x00"+strings.ToLower(existing.Type)] = i
				if existing.Primary {
					primaryIdx = i
				}
			}
		}
		for _, one := range list(v) {
			e, err := readEmail(one)
			if err != nil {
				return err
			}
			key := strings.ToLower(e.Value) + "\x00" + strings.ToLower(e.Type)
			if idx, exists := seen[key]; exists {
				if e.Primary {
					next[idx].Primary = true
					primaryIdx = idx
				}
				continue
			}
			if len(next) >= maxEmails {
				return bad(invalidValue, "emails: more than %d", maxEmails)
			}
			idx := len(next)
			seen[key] = idx
			next = append(next, e)
			if e.Primary {
				primaryIdx = idx
			}
		}
		if primaryIdx >= 0 {
			for i := range next {
				next[i].Primary = i == primaryIdx
			}
		}
		u.Emails = next
		return nil
	}

	m, err := t.filter.emailMatch()
	if err != nil {
		return err
	}
	if err := t.end(); err != nil {
		return err
	}
	var change map[string]any
	switch t.part {
	case "value", "type", "primary":
		change = map[string]any{t.part: v}
	case "":
		if change, err = object("emails", v); err != nil {
			return err
		}
	default:
		return nil // display and the like are not kept
	}
	found := false
	for i := range u.Emails {
		if !m.of(u.Emails[i]) {
			continue
		}
		found = true
		if err := setEmail(&u.Emails[i], change); err != nil {
			return err
		}
		if p, _ := change["primary"]; p != nil && u.Emails[i].Primary {
			onlyPrimary(u, i)
		}
	}
	if found {
		return nil
	}
	if !add {
		return bad(noTarget, "path: the user has no address like this")
	}
	var e domain.SCIMEmail // what the filter says, and the value
	if m.value != nil {
		e.Value = *m.value
	}
	if m.kind != nil {
		e.Type = *m.kind
	}
	e.Primary = m.primary != nil && *m.primary
	if err := setEmail(&e, change); err != nil {
		return err
	}
	for field, s := range map[string]string{"emails.value": e.Value, "emails.type": e.Type} { // the filter was not checked as a value
		if _, err := text(field, s); err != nil {
			return err
		}
	}
	addEmail(u, e)
	return tooManyEmails(u)
}

func tooManyEmails(u *domain.SCIMUser) error {
	if len(u.Emails) > maxEmails {
		return bad(invalidValue, "emails: more than %d", maxEmails)
	}
	return nil
}

// patchUser applies the operations in order. The caller drops the result when one of them fails.
func patchUser(u *domain.SCIMUser, ops []operation) error {
	for _, o := range ops {
		if o.path == "" {
			attrs, err := object("value", o.value)
			if err != nil {
				return bad(invalidValue, "value: without a path, an object with attributes is expected")
			}
			if err := setUserAttributes(u, attrs, o.op == "add"); err != nil {
				return err
			}
			continue
		}
		t, ok, err := readPath(o.path, schemaUser)
		if err != nil {
			return err
		}
		switch {
		case !ok:
		case t.attr == "id" || t.attr == "schemas" || t.attr == "meta" || t.attr == "groups":
			err = bad(mutability, "%s is read-only", t.attr)
		case o.op == "remove":
			err = removeFromUser(u, t)
		default:
			err = setUser(u, t, o.value, o.op == "add")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func removeFromUser(u *domain.SCIMUser, t target) error {
	switch t.attr {
	case "username":
		return bad(mutability, "userName is required and cannot be removed")
	case "active":
		return bad(mutability, "active cannot be removed; send true or false")
	case "emails":
		if t.filter == nil {
			break
		}
		m, err := t.filter.emailMatch()
		if err != nil {
			return err
		}
		if err := t.end(); err != nil {
			return err
		}
		switch t.part {
		case "", "value": // an address without its value is none
			u.Emails = slices.DeleteFunc(u.Emails, m.of)
		case "type", "primary":
			for i := range u.Emails {
				if m.of(u.Emails[i]) {
					if t.part == "type" {
						u.Emails[i].Type = ""
					} else {
						u.Emails[i].Primary = false
					}
				}
			}
		}
		return nil
	}
	return setUser(u, t, nil, false)
}
