package domain

import (
	"strings"
	"testing"
)

func TestParseHierarchyNodeSpec(t *testing.T) {
	for name, c := range map[string]struct{ resource, spec, slug, says string }{
		"nothing":            {"payments", `{}`, "payments", ""},
		"no spec":            {"payments", `null`, "payments", ""},
		"a dash":             {"data-platform", `{}`, "data_platform", ""},
		"a slug":             {"eu-payments", `{"parent":"eu","slug":"payments"}`, "payments", ""},
		"its own parent":     {"a", `{"parent":"a"}`, "", "its own parent"},
		"parent is no name":  {"a", `{"parent":"B/c"}`, "", "not the name"},
		"slug with a dot":    {"a", `{"slug":"a.b"}`, "", "slug"},
		"slug too long":      {"a", `{"slug":"` + strings.Repeat("a", 64) + `"}`, "", "slug"},
		"mistyped":           {"a", `{"parnet":"b"}`, "", "unknown field"},
		"empty tag":          {"a", `{"tags":[" "]}`, "", "tag"},
		"too many tags":      {"a", `{"tags":["` + strings.Repeat(`a","`, 50) + `a"]}`, "", "more than 50"},
		"displayName length": {"a", `{"displayName":"` + strings.Repeat("a", 201) + `"}`, "", "displayName"},
	} {
		s, err := ParseHierarchyNodeSpec(c.resource, []byte(c.spec))
		if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) || err == nil && s.Slug != c.slug {
			t.Errorf("%s: %+v %v", name, s, err)
		}
	}
}
