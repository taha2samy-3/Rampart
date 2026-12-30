package store

import (
	"testing"

	"rampart/internal/analyzer/matcher"
)

func TestPickFixedVersions(t *testing.T) {
	const cve = "CVE-2026-154395"
	byVuln := map[string][]matcher.Advisory{cve: {
		{ID: cve, PurlBase: "pkg:npm/fastify", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "5.12.10"},
		{ID: cve, PurlBase: "pkg:npm/fastify", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "4.0.0", Fixed: "4.29.1"},
	}}
	k5 := NewFixedVersionKey(cve, "pkg:npm/fastify@5.12.9", "pkg:npm/fastify", "5.12.9")
	k4 := NewFixedVersionKey(cve, "", "pkg:npm/fastify", "4.12.0")
	patched := NewFixedVersionKey(cve, "", "pkg:npm/fastify", "5.12.10")
	wolfi := NewFixedVersionKey(cve, "pkg:apk/wolfi/fastify@5.12.9?distro=wolfi", "pkg:apk/wolfi/fastify", "5.12.9")
	got := pickFixedVersions([]FixedVersionKey{k5, k4, patched, wolfi}, byVuln)
	if got[k5] != "5.12.10" || got[k4] != "4.29.1" || len(got) != 2 {
		t.Errorf("fixes %v: want 5.12.10 and 4.29.1, none for the patched one and none of npm's for Wolfi", got)
	}
}

// Only a distribution's package URL tells more than its base: the key of any other package is the same whatever its qualifiers.
func TestNewFixedVersionKey(t *testing.T) {
	if NewFixedVersionKey("CVE-1", "pkg:npm/a@1?x=1", "pkg:npm/a", "1") != NewFixedVersionKey("CVE-1", "", "pkg:npm/a", "1") {
		t.Error("the qualifiers of an npm package split its key")
	}
	if NewFixedVersionKey("CVE-1", "pkg:deb/debian/a@1?distro=debian-12", "pkg:deb/debian/a", "1") == NewFixedVersionKey("CVE-1", "pkg:deb/debian/a@1?distro=debian-13", "pkg:deb/debian/a", "1") {
		t.Error("two releases of Debian share a key")
	}
}

func TestAgreedFix(t *testing.T) {
	a, b, open := FixedVersionKey{Purl: "a"}, FixedVersionKey{Purl: "b"}, FixedVersionKey{Purl: "open"}
	fixes := map[FixedVersionKey]string{a: "2", b: "3", {Purl: "a2"}: "2"}
	for name, tc := range map[string]struct {
		keys []FixedVersionKey
		want string
	}{
		"one": {[]FixedVersionKey{a}, "2"}, "the same": {[]FixedVersionKey{a, {Purl: "a2"}}, "2"}, "different": {[]FixedVersionKey{a, b}, ""},
		"one of them open": {[]FixedVersionKey{a, open}, ""}, "open first": {[]FixedVersionKey{open, a}, ""}, "none": {nil, ""},
	} {
		if got := AgreedFix(fixes, tc.keys); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
