package enrich

import (
	"slices"
	"testing"
)

func TestIdentify(t *testing.T) {
	for _, tc := range []struct {
		name, id          string
		aliases, upstream []string
		canonical         string
		all, registerable []string
		distribution      bool
	}{
		{name: "a GitHub advisory with a CVE", id: "GHSA-1", aliases: []string{"CVE-2024-2"}, canonical: "CVE-2024-2",
			all: []string{"GHSA-1"}, registerable: []string{"GHSA-1"}},
		{name: "a distribution's record of one CVE", id: "DEBIAN-CVE-2024-1", upstream: []string{"CVE-2024-1"}, canonical: "CVE-2024-1",
			all: []string{"DEBIAN-CVE-2024-1"}, registerable: []string{"DEBIAN-CVE-2024-1"}, distribution: true},
		{name: "the same CVE twice, and another distribution's record", id: "USN-1", upstream: []string{"cve-2024-1", "CVE-2024-1", "UBUNTU-CVE-2024-1"},
			canonical: "CVE-2024-1", all: []string{"USN-1"}, registerable: []string{"USN-1"}, distribution: true},
		{name: "an advisory about two", id: "RHSA-2024:1", upstream: []string{"CVE-2024-9", "CVE-2024-1"}, canonical: "RHSA-2024:1",
			all: []string{"CVE-2024-1", "CVE-2024-9"}, registerable: []string{}},
		{name: "an alias says it, upstream does not count", id: "X-1", aliases: []string{"CVE-2024-5"}, upstream: []string{"CVE-2024-1"},
			canonical: "CVE-2024-5", all: []string{"X-1"}, registerable: []string{"X-1"}},
		{name: "a record that is itself a CVE", id: "CVE-2024-7", upstream: []string{"CVE-2024-1"}, canonical: "CVE-2024-7",
			all: []string{}, registerable: []string{}},
		{name: "upstream names no CVE", id: "Y-1", upstream: []string{"GHSA-2"}, canonical: "Y-1", all: []string{}, registerable: []string{}},
	} {
		got := identify(tc.id, tc.aliases, tc.upstream)
		if got.canonical != tc.canonical || got.distribution != tc.distribution || !slices.Equal(got.all, tc.all) || !slices.Equal(got.registerable, tc.registerable) {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}
