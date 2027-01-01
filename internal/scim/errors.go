package scim

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"rampart/internal/store"
)

// failure is an answer of RFC 7644 section 3.12: an HTTP status and, for some of the 400s and the 409, a scimType.
type failure struct {
	status int
	kind   string
	detail string
}

func (f *failure) Error() string { return f.detail }

func bad(kind, format string, args ...any) *failure {
	return &failure{http.StatusBadRequest, kind, fmt.Sprintf(format, args...)}
}

const (
	invalidFilter = "invalidFilter"
	invalidPath   = "invalidPath"
	invalidSyntax = "invalidSyntax"
	invalidValue  = "invalidValue"
	mutability    = "mutability"
	noTarget      = "noTarget"
	uniqueness    = "uniqueness"
)

// asFailure turns what the store answers into what the provider is told.
func asFailure(err error) *failure {
	var f *failure
	switch {
	case errors.As(err, &f):
		return f
	case errors.Is(err, store.ErrNotFound):
		return &failure{http.StatusNotFound, "", "there is no such resource"}
	case errors.Is(err, store.ErrSCIMTaken):
		return &failure{http.StatusConflict, uniqueness, "another resource has this userName or displayName"}
	case errors.Is(err, store.ErrSCIMNoSuchUser):
		return bad(invalidValue, "members: at least one of them is not a user this provider sent; a group in a group is not supported")
	}
	return nil
}

// Limits on what is kept of one resource.
const (
	maxText   = 1024
	maxEmails = 50
)

// text checks a string before it is stored.
func text(field string, v any) (string, error) {
	if v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", bad(invalidValue, "%s: a string is expected", field)
	}
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxText {
		return "", bad(invalidValue, "%s: longer than %d characters", field, maxText)
	}
	if strings.ContainsFunc(s, unicode.IsControl) {
		return "", bad(invalidValue, "%s: control characters are not allowed", field)
	}
	return s, nil
}

// truth reads a boolean. Entra ID sends "True" and "False" as strings unless its tenant URL asks for the standard.
func truth(field string, v any) (bool, error) {
	switch t := v.(type) {
	case bool:
		return t, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, bad(invalidValue, "%s: true or false is expected", field)
}

// object reads a JSON object. Names of attributes are not case sensitive (RFC 7643 section 2.1), so they are lowered.
// Duplicate logical keys after case folding are rejected instead of resolving arbitrarily by map iteration order.
func object(field string, v any) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, bad(invalidSyntax, "%s: an object is expected", field)
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		lk := strings.ToLower(k)
		if _, dup := out[lk]; dup {
			return nil, bad(invalidSyntax, "%s: duplicate attribute %q", field, k)
		}
		out[lk] = v
	}
	return out, nil
}

// list reads an array; one value alone counts as an array of one.
func list(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	}
	return []any{v}
}

const (
	schemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaList  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	schemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	schemaError = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// wants refuses a body that says it is something else. A body that says nothing is taken for what the address means.
func wants(body map[string]any, schema string) error {
	named := list(body["schemas"])
	for _, s := range named {
		if t, ok := s.(string); ok && strings.EqualFold(t, schema) {
			return nil
		}
	}
	if len(named) == 0 {
		return nil
	}
	return bad(invalidSyntax, "schemas: %s is expected", schema)
}

// attribute takes the URN of the core schema off a name, and lowers it. ok is false for an attribute of another schema.
func attribute(name, schema string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimPrefix(name, strings.ToLower(schema)+":")
	return name, !strings.HasPrefix(name, "urn:")
}
