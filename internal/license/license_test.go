package license

import (
	"reflect"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		name          string
		raw           []string
		expression    string
		ids           []string
		notRecognised []string
	}{
		{"nothing", nil, "", nil, nil},
		{"empty strings", []string{"", "  "}, "", nil, nil},
		{"one id", []string{"MIT"}, "MIT", []string{"MIT"}, nil},
		{"id in another case", []string{"apache-2.0"}, "Apache-2.0", []string{"Apache-2.0"}, nil},
		{"expression kept", []string{"MIT OR Apache-2.0"}, "MIT OR Apache-2.0", []string{"Apache-2.0", "MIT"}, nil},
		{"nested expression", []string{"(MIT OR Apache-2.0) AND BSD-3-Clause"}, "(MIT OR Apache-2.0) AND BSD-3-Clause", []string{"Apache-2.0", "BSD-3-Clause", "MIT"}, nil},
		{"exception is not an id", []string{"GPL-2.0-only WITH Classpath-exception-2.0"}, "GPL-2.0-only WITH Classpath-exception-2.0", []string{"GPL-2.0-only"}, nil},
		{"deprecated id is an id", []string{"GPL-2.0"}, "GPL-2.0", []string{"GPL-2.0"}, nil},
		{"or-later plus", []string{"Apache-2.0+"}, "Apache-2.0+", []string{"Apache-2.0"}, nil},
		{"licence ref is not an id", []string{"LicenseRef-acme"}, "LicenseRef-acme", nil, nil},
		{"alias", []string{"Apache License, Version 2.0"}, "Apache-2.0", []string{"Apache-2.0"}, nil},
		{"alias with odd spacing", []string{"  The  MIT   License "}, "MIT", []string{"MIT"}, nil},
		{"url of an id", []string{"https://opensource.org/licenses/BSD-3-Clause"}, "BSD-3-Clause", []string{"BSD-3-Clause"}, nil},
		{"apache url", []string{"http://www.apache.org/licenses/LICENSE-2.0.txt"}, "Apache-2.0", []string{"Apache-2.0"}, nil},
		{"several entries are all required", []string{"MIT", "Apache-2.0"}, "MIT AND Apache-2.0", []string{"Apache-2.0", "MIT"}, nil},
		{"an OR entry keeps its brackets", []string{"MIT OR Apache-2.0", "BSD-3-Clause"}, "(MIT OR Apache-2.0) AND BSD-3-Clause", []string{"Apache-2.0", "BSD-3-Clause", "MIT"}, nil},
		{"duplicates once", []string{"MIT", "mit"}, "MIT", []string{"MIT"}, nil},
		{"ambiguous name stays raw", []string{"GPL"}, "", nil, []string{"GPL"}},
		{"version without only or later stays raw", []string{"GPLv3"}, "", nil, []string{"GPLv3"}},
		{"bsd without clauses stays raw", []string{"BSD License"}, "", nil, []string{"BSD License"}},
		{"lower-case operator is not SPDX", []string{"mit or apache-2.0"}, "", nil, []string{"mit or apache-2.0"}},
		{"NOASSERTION says nothing", []string{"NOASSERTION"}, "", nil, []string{"NOASSERTION"}},
		{"unknown url", []string{"https://example.com/license"}, "", nil, []string{"https://example.com/license"}},
		{"partly recognised has no expression", []string{"MIT", "Custom EULA"}, "", []string{"MIT"}, []string{"Custom EULA"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Normalize(c.raw)
			if r.Expression != c.expression {
				t.Errorf("expression = %q, want %q", r.Expression, c.expression)
			}
			if !reflect.DeepEqual(r.IDs, c.ids) {
				t.Errorf("ids = %q, want %q", r.IDs, c.ids)
			}
			if !reflect.DeepEqual(r.NotRecognised, c.notRecognised) {
				t.Errorf("not recognised = %q, want %q", r.NotRecognised, c.notRecognised)
			}
		})
	}
}

func TestGroupsByStructure(t *testing.T) {
	strong := Group{Key: "strong-copyleft", Licenses: []string{"GPL-2.0-only", "GPL-3.0-only", "GPL-3.0-or-later"}}
	permissive := Group{Key: "permissive", Licenses: []string{"MIT", "Apache-2.0", "BSD-3-Clause"}}
	tenant := Group{Key: "acme-ns/proprietary", Licenses: []string{"LicenseRef-acme"}}
	all := []Group{strong, permissive, tenant}
	cases := []struct {
		name string
		raw  []string
		want []string
	}{
		{"single licence in a group", []string{"MIT"}, []string{"permissive"}},
		{"case does not matter", []string{"gpl-3.0-only"}, []string{"strong-copyleft"}},
		{"in no group", []string{"MPL-2.0"}, nil},
		{"OR may be used under MIT, so not strong copyleft", []string{"MIT OR GPL-3.0-only"}, nil},
		{"OR with every branch in the group", []string{"MIT OR Apache-2.0"}, []string{"permissive"}},
		{"AND carries both", []string{"MIT AND GPL-3.0-only"}, []string{"strong-copyleft", "permissive"}},
		{"AND inside OR: one branch escapes", []string{"(MIT AND GPL-3.0-only) OR Apache-2.0"}, []string{"permissive"}},
		{"OR inside AND: the AND part forces it", []string{"(MIT OR Apache-2.0) AND GPL-2.0-only"}, []string{"strong-copyleft", "permissive"}},
		{"OR of two copyleft branches", []string{"GPL-2.0-only OR GPL-3.0-or-later"}, []string{"strong-copyleft"}},
		{"exception compared by its licence", []string{"GPL-2.0-only WITH Classpath-exception-2.0"}, []string{"strong-copyleft"}},
		{"plus compared as written", []string{"GPL-2.0+"}, nil},
		{"licence reference in a tenant group", []string{"LicenseRef-acme"}, []string{"acme-ns/proprietary"}},
		{"entries are ANDed", []string{"MIT", "GPL-3.0-only"}, []string{"strong-copyleft", "permissive"}},
		{"an unrecognised entry does not hide a recognised one", []string{"Custom EULA", "GPL-3.0-only"}, []string{"strong-copyleft"}},
		{"nothing recognised, no group", []string{"Custom EULA"}, nil},
		{"no licence, no group", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Normalize(c.raw).Groups(all)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("groups of %q = %q, want %q", c.raw, got, c.want)
			}
		})
	}
	if got := Normalize([]string{"MIT"}).Groups(nil); got != nil {
		t.Errorf("no groups installed should give none, got %q", got)
	}
}

func TestParseCanonicalRefusesWhatIsNotAnExpression(t *testing.T) {
	for _, s := range []string{"", "AND", "MIT AND", "(MIT", "MIT)", "MIT WITH", "MIT OR OR Apache-2.0"} {
		if _, err := parseCanonical(s); err == nil {
			t.Errorf("parseCanonical(%q) should fail", s)
		}
	}
}

func TestIsKnownID(t *testing.T) {
	if id, ok := IsKnownID("apache-2.0"); !ok || id != "Apache-2.0" {
		t.Errorf("apache-2.0 -> %q %v", id, ok)
	}
	if _, ok := IsKnownID("GPL-2.0"); !ok {
		t.Error("a deprecated id is still an id of the list")
	}
	if _, ok := IsKnownID("Not-A-Licence"); ok {
		t.Error("an unknown id must not be known")
	}
	if ListVersion() == "" {
		t.Error("the list version should be known")
	}
}
