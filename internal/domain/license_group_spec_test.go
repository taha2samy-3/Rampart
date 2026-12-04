package domain

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseLicenseGroupSpec(t *testing.T) {
	s, err := ParseLicenseGroupSpec([]byte(`{"description":"d","basis":"Ours","licenses":["gpl-3.0-only","GPL-3.0-only","GPL-2.0","LicenseRef-acme-eula"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"GPL-3.0-only", "GPL-2.0", "LicenseRef-acme-eula"}; !reflect.DeepEqual(s.Licenses, want) {
		t.Errorf("licenses = %q, want %q (canonical case, duplicates dropped)", s.Licenses, want)
	}
	if s.Basis != "Ours" || s.Description != "d" {
		t.Errorf("basis and description should be kept: %+v", s)
	}

	for _, c := range []struct{ spec, reason string }{
		{`{"licenses":[]}`, "licenses is empty"},
		{`{}`, "licenses is empty"},
		{`{"licenses":["MIT","GPLv3","Apache 2"]}`, "GPLv3, Apache 2"},
		{`{"licenses":["MIT OR Apache-2.0"]}`, "MIT OR Apache-2.0"},
		{`{"licenses":[""]}`, `""`},
		{`{"licenses":"MIT"}`, "not a valid licence group"},
	} {
		_, err := ParseLicenseGroupSpec([]byte(c.spec))
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: want an error naming %q, got %v", c.spec, c.reason, err)
		}
	}
	if _, err := ParseLicenseGroupSpec([]byte(`{"licenses":["Nope"]}`)); err == nil || !strings.Contains(err.Error(), "SPDX licence list 3.") {
		t.Errorf("the refusal should name the list version, got %v", err)
	}
}

func TestLicenseGroupsInForce(t *testing.T) {
	stored := []StoredLicenseGroup{
		{Origin: "cluster", Name: "permissive", Spec: []byte(`{"licenses":["MIT"]}`), InForce: true},
		{Origin: "tenant", Namespace: "acme-ns", Name: "permissive", Spec: []byte(`{"licenses":["ISC"]}`), InForce: true},
		{Origin: "cluster", Name: "never-valid", Spec: []byte(`{"licenses":["Nope"]}`), Error: "bad"},
	}
	got := LicenseGroupsInForce(stored)
	if len(got) != 2 || got[0].Key != "permissive" || got[1].Key != "acme-ns/permissive" {
		t.Fatalf("groups in force = %+v", got)
	}
}
