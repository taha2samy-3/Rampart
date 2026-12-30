package matcher_test

import (
	"slices"
	"testing"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
)

func fixComp(purl, version string) domain.SBOMComponent {
	base := purl
	for i, r := range purl {
		if r == '@' || r == '?' {
			base = purl[:i]
			break
		}
	}
	return domain.SBOMComponent{Purl: purl, PurlBase: base, Version: version}
}

func inRange(eco, base, rangeType, introduced, fixed, last string) matcher.Advisory {
	return matcher.Advisory{ID: "CVE-1", Ecosystem: eco, PurlBase: base, RangeType: rangeType, Introduced: introduced, Fixed: fixed, LastAffected: last}
}

func TestFixedVersion(t *testing.T) {
	const eco, semver = "ECOSYSTEM", "SEMVER"
	// DEBIAN-CVE-2024-2379 as OSV publishes it (read 2026-12-30): open in Debian 12, fixed in 13 and 14.
	curl := []matcher.Advisory{
		inRange("Debian:12", "pkg:deb/debian/curl", eco, "0", "", ""),
		inRange("Debian:13", "pkg:deb/debian/curl", eco, "0", "8.7.1-1", ""),
		inRange("Debian:14", "pkg:deb/debian/curl", eco, "0", "8.7.1-1", ""),
	}
	openssl := []matcher.Advisory{
		inRange("Debian:12", "pkg:deb/debian/openssl", eco, "0", "3.0.18-1", ""),
		inRange("Debian:13", "pkg:deb/debian/openssl", eco, "0", "3.5.1-1", ""),
	}
	rocky := []matcher.Advisory{inRange("Rocky Linux:9", "pkg:rpm/rocky-linux/openssl", eco, "0", "1:3.0.7-28.el9", "")}
	fastify := []matcher.Advisory{
		inRange("npm", "pkg:npm/fastify", semver, "0", "5.12.10", ""),
		inRange("npm", "pkg:npm/fastify", semver, "4.0.0", "4.29.1", ""),
	}
	for name, tc := range map[string]struct {
		purl, version string
		advisories    []matcher.Advisory
		want          string
	}{
		"a release without a fix gets none from the next release": {"pkg:deb/debian/curl@7.88.1-10?distro=debian-12", "7.88.1-10", curl, ""},
		"the release that is fixed":                               {"pkg:deb/debian/curl@8.5.0-1?distro=debian-13", "8.5.0-1", curl, "8.7.1-1"},
		"a release named by word":                                 {"pkg:deb/debian/curl@8.5.0-1?distro=trixie", "8.5.0-1", curl, "8.7.1-1"},
		"no release in the package URL":                           {"pkg:deb/debian/curl@8.5.0-1", "8.5.0-1", curl, ""},
		"another distribution":                                    {"pkg:deb/ubuntu/curl@8.5.0-1?distro=ubuntu-24.04", "8.5.0-1", curl, ""},
		"a distribution the matcher does not know":                {"pkg:deb/devuan/curl@8.5.0-1?distro=devuan-5", "8.5.0-1", curl, ""},
		"found by the source package":                             {"pkg:deb/debian/libssl3@3.0.15-1?distro=debian-12&upstream=openssl", "3.0.15-1", openssl, "3.0.18-1"},
		"the source has its own version, already fixed":           {"pkg:deb/debian/libssl3@1.0-1?distro=debian-12&upstream=openssl%403.0.18-1", "1.0-1", openssl, ""},
		"an RPM with its epoch in a qualifier":                    {"pkg:rpm/rocky/openssl@3.0.7-20.el9?epoch=1&distro=rocky-9.3", "3.0.7-20.el9", rocky, "1:3.0.7-28.el9"},
		"an RPM that is fixed":                                    {"pkg:rpm/rocky/openssl@3.0.7-28.el9?epoch=1&distro=rocky-9.3", "3.0.7-28.el9", rocky, ""},

		"the fix of its own line, the lowest": {"pkg:npm/fastify@4.12.0", "4.12.0", fastify, "4.29.1"},
		"the only range it is in":             {"pkg:npm/fastify@5.12.9", "5.12.9", fastify, "5.12.10"},
		"already fixed":                       {"pkg:npm/fastify@5.12.10", "5.12.10", fastify, ""},
		"10 is after 9":                       {"pkg:npm/a@1.9.0", "1.9.0", []matcher.Advisory{inRange("npm", "pkg:npm/a", semver, "0", "1.10.0", ""), inRange("npm", "pkg:npm/a", semver, "1.0.0", "1.9.5", "")}, "1.9.5"},
		"a release candidate comes before":    {"pkg:pypi/django@5.0rc1", "5.0rc1", []matcher.Advisory{inRange("PyPI", "pkg:pypi/django", eco, "0", "5.0", "")}, "5.0"},
		"a Maven qualifier":                   {"pkg:maven/a/b@1.0-SNAPSHOT", "1.0-SNAPSHOT", []matcher.Advisory{inRange("Maven", "pkg:maven/a/b", eco, "0", "1.0", "")}, "1.0"},

		"a publisher that says there is no fix": {"pkg:npm/a@1.0.0", "1.0.0", []matcher.Advisory{inRange("npm", "pkg:npm/a", semver, "0", "2.0.0", ""), inRange("npm", "pkg:npm/a", semver, "0", "", "")}, ""},
		"an open range it is not in":            {"pkg:npm/a@1.0.0", "1.0.0", []matcher.Advisory{inRange("npm", "pkg:npm/a", semver, "3.0.0", "", ""), inRange("npm", "pkg:npm/a", semver, "0", "2.0.0", "")}, "2.0.0"},
		"a last affected version is no fix":     {"pkg:npm/a@1.0.0", "1.0.0", []matcher.Advisory{inRange("npm", "pkg:npm/a", semver, "0", "", "1.5.0")}, ""},
		"beside a range that names one":         {"pkg:npm/a@1.0.0", "1.0.0", []matcher.Advisory{inRange("npm", "pkg:npm/a", semver, "0", "", "1.5.0"), inRange("npm", "pkg:npm/a", semver, "0", "1.6.0", "")}, "1.6.0"},
		"a list of versions names none":         {"pkg:npm/a@1.0.0", "1.0.0", []matcher.Advisory{{ID: "CVE-1", Ecosystem: "npm", PurlBase: "pkg:npm/a", RangeType: "VERSIONS", Versions: []string{"1.0.0"}}, inRange("npm", "pkg:npm/a", semver, "0", "1.6.0", "")}, "1.6.0"},
		"an advisory that names no ecosystem":   {"pkg:npm/a@1.0.0", "1.0.0", []matcher.Advisory{inRange("", "pkg:npm/a", eco, "0", "2.0.0", "")}, ""},
		"another package":                       {"pkg:npm/b@1.0.0", "1.0.0", fastify, ""},
		"no version":                            {"pkg:npm/fastify", "", fastify, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := matcher.FixedVersion(fixComp(tc.purl, tc.version), tc.advisories)
			if got != tc.want {
				t.Errorf("fix %q, want %q", got, tc.want)
			}
			slices.Reverse(tc.advisories)
			if again := matcher.FixedVersion(fixComp(tc.purl, tc.version), tc.advisories); again != got {
				t.Errorf("fix %q in one order of the advisories and %q in the other", got, again)
			}
		})
	}
}

func TestAdvisoryBases(t *testing.T) {
	for purl, want := range map[string][]string{
		"pkg:npm/a@1": {"pkg:npm/a"},
		"pkg:deb/debian/libssl3@3?upstream=openssl":                 {"pkg:deb/debian/openssl"},
		"pkg:rpm/rocky/openssl-libs@3?upstream=openssl-3-1.src.rpm": {"pkg:rpm/rocky-linux/openssl", "pkg:rpm/rocky-linux/openssl-libs"},
	} {
		if got := matcher.AdvisoryBases(fixComp(purl, "3")); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", purl, got, want)
		}
	}
	if got := matcher.AdvisoryBases(domain.SBOMComponent{Name: "x"}); got != nil {
		t.Errorf("no package URL: %v", got)
	}
}
