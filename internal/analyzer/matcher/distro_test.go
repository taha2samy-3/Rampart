package matcher_test

import (
	"context"
	"sort"
	"strings"
	"testing"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
	"rampart/internal/normalize"
)

func installed(t *testing.T, purl, version string) domain.SBOMComponent {
	t.Helper()
	canonical, base, err := normalize.CanonicalPURL(purl)
	if err != nil {
		t.Fatal(err)
	}
	return domain.SBOMComponent{Purl: canonical, PurlBase: base, Name: base[strings.LastIndexByte(base, '/')+1:], Version: version}
}

func ranged(id, ecosystem, base, fixed string) matcher.Advisory {
	return matcher.Advisory{ID: id, Ecosystem: ecosystem, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: fixed, PurlBase: base, CVSSScore: 7.5}
}

// The ecosystems and package URLs are those of OSV's own records for openssl (read from api.osv.dev on 2026-12-23), and the
// component URLs have the qualifiers that Syft and Trivy write (read in their source on the same day).
var opensslAdvisories = []matcher.Advisory{
	ranged("DEB-11", "Debian:11", "pkg:deb/debian/openssl", "1.1.1w-0+deb11u9"),
	ranged("DEB-12", "Debian:12", "pkg:deb/debian/openssl", "3.0.18-1~deb12u2"),
	ranged("DEB-13", "Debian:13", "pkg:deb/debian/openssl", "3.5.4-1~deb13u2"),
	ranged("UBU-22", "Ubuntu:22.04:LTS", "pkg:deb/ubuntu/openssl", "3.0.2-0ubuntu1.20"),
	ranged("UBU-24", "Ubuntu:24.04:LTS", "pkg:deb/ubuntu/openssl", "3.0.13-0ubuntu3.6"),
	ranged("UBU-PRO-22", "Ubuntu:Pro:22.04:LTS", "pkg:deb/ubuntu/openssl", "99"),
	ranged("UBU-25.10", "Ubuntu:25.10", "pkg:deb/ubuntu/openssl", "3.5.3-1ubuntu3"),
	ranged("ALP-3.1", "Alpine:v3.1", "pkg:apk/alpine/openssl", "99"),
	ranged("ALP-3.19", "Alpine:v3.19", "pkg:apk/alpine/openssl", "3.1.4-r5"),
	ranged("ALP-3.20", "Alpine:v3.20", "pkg:apk/alpine/openssl", "3.3.2-r4"),
	ranged("WOLFI", "Wolfi", "pkg:apk/wolfi/openssl", "3.4.1-r0"),
	ranged("WOLFI-SUB", "Wolfi", "pkg:apk/wolfi/libssl3", "3.4.1-r0"),
	ranged("ROCKY-9", "Rocky Linux:9", "pkg:rpm/rocky-linux/openssl-libs", "1:3.0.7-27.el9"),
	ranged("ROCKY-9-SRC", "Rocky Linux:9", "pkg:rpm/rocky-linux/openssl", "1:3.0.7-27.el9"),
	ranged("ROCKY-9-KERNEL", "Rocky Linux:9", "pkg:rpm/rocky-linux/kernel", "5.14.0-999.el9"),
	ranged("ROCKY-9-HEADERS", "Rocky Linux:9", "pkg:rpm/rocky-linux/kernel-headers", "5.14.0-999.el9"),
	ranged("DEB-12-KERNEL", "Debian:12", "pkg:deb/debian/linux", "6.1.999-1"),
	ranged("DEB-12-EPOCH", "Debian:12", "pkg:deb/debian/epochal", "1:2.0-1"),
	ranged("UBU-22-KERNEL", "Ubuntu:22.04:LTS", "pkg:deb/ubuntu/linux", "5.15.0-999.1"),
	ranged("ROCKY-8", "Rocky Linux:8", "pkg:rpm/rocky-linux/openssl-libs", "99:1"),
	ranged("ALMA-9", "AlmaLinux:9", "pkg:rpm/almalinux/openssl-libs", "1:3.0.7-27.el9"),
	ranged("RHEL-9", "Red Hat:enterprise_linux:9::baseos", "pkg:rpm/redhat/openssl-libs", "1:3.0.7-27.el9"),
	ranged("RHEL-8", "Red Hat:enterprise_linux:8::baseos", "pkg:rpm/redhat/openssl-libs", "99:1"),
	ranged("RHEL-EUS", "Red Hat:rhel_eus:9.2::baseos", "pkg:rpm/redhat/openssl-libs", "99:1"),
	ranged("ROOT", "Root:Debian:12", "pkg:deb/debian/openssl", "99"),
}

func TestMatcher_ReleaseAndSourceOfADistribution(t *testing.T) {
	cases := []struct {
		name, purl, version string
		want                string // the advisories, sorted
	}{
		{"Debian: only its own release", "pkg:deb/debian/openssl@3.0.17-1~deb12u2?arch=amd64&distro=debian-12", "3.0.17-1~deb12u2", "DEB-12"},
		{"Debian: a point release", "pkg:deb/debian/openssl@3.0.17-1~deb12u2?distro=debian-12.5", "3.0.17-1~deb12u2", "DEB-12"},
		{"Debian: a code name", "pkg:deb/debian/openssl@3.0.17-1~deb12u2?distro=bookworm", "3.0.17-1~deb12u2", "DEB-12"},
		{"Debian: fixed in its release, not in the next", "pkg:deb/debian/openssl@3.0.18-1~deb12u2?distro=debian-12", "3.0.18-1~deb12u2", ""},
		{"Debian: the binary package by its source", "pkg:deb/debian/libssl3@3.0.17-1~deb12u2?distro=debian-12&upstream=openssl", "3.0.17-1~deb12u2", "DEB-12"},
		{"Debian: a source with a version of its own, affected", "pkg:deb/debian/libssl-meta@9.9-1?distro=debian-12&upstream=openssl%403.0.17-1~deb12u2", "9.9-1", "DEB-12"},
		{"Debian: a source with a version of its own, fixed", "pkg:deb/debian/libssl-meta@1.0-1?distro=debian-12&upstream=openssl%403.0.18-1~deb12u2", "1.0-1", ""},
		{"Ubuntu: LTS, without the Pro fixes", "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.10?distro=ubuntu-22.04&upstream=openssl", "3.0.2-0ubuntu1.10", "UBU-22"},
		{"Ubuntu: a release that is no LTS", "pkg:deb/ubuntu/openssl@3.5.3-1ubuntu2?distro=ubuntu-25.10", "3.5.3-1ubuntu2", "UBU-25.10"},
		{"Alpine: 3.19 is not 3.1", "pkg:apk/alpine/libcrypto3@3.1.4-r2?distro=alpine-3.19.1&upstream=openssl", "3.1.4-r2", "ALP-3.19"},
		{"Alpine: the number alone, as Trivy writes it", "pkg:apk/alpine/openssl@3.1.4-r2?distro=3.19.1", "3.1.4-r2", "ALP-3.19"},
		{"Alpine: without a patch release", "pkg:apk/alpine/openssl@3.1.4-r2?distro=alpine-3.19", "3.1.4-r2", "ALP-3.19"},
		{"Wolfi: no releases, by its own name and by its source", "pkg:apk/wolfi/libssl3@3.4.0-r0?upstream=openssl", "3.4.0-r0", "WOLFI,WOLFI-SUB"},
		{"Rocky: the namespace OSV uses", "pkg:rpm/rocky-linux/openssl-libs@3.0.7-20.el9?distro=rocky-linux-9&epoch=1", "3.0.7-20.el9", "ROCKY-9"},
		{"Alma: the namespace Trivy uses", "pkg:rpm/alma/openssl-libs@3.0.7-20.el9?distro=alma-9.3&epoch=1", "3.0.7-20.el9", "ALMA-9"},
		{"Rocky: by the binary name", "pkg:rpm/rocky/openssl-libs@3.0.7-20.el9?distro=rocky-9.2&epoch=1&upstream=openssl-3.0.7-20.el9.src.rpm", "3.0.7-20.el9", "ROCKY-9,ROCKY-9-SRC"},
		{"Rocky: by the source name alone", "pkg:rpm/rocky/openssl-fips@3.0.7-20.el9?distro=rocky-9.2&epoch=1&upstream=openssl-3.0.7-20.el9.src.rpm", "1:3.0.7-20.el9", "ROCKY-9-SRC"},
		{"Rocky: by the source name, fixed", "pkg:rpm/rocky/openssl-fips@3.0.7-27.el9?distro=rocky-9.2&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm", "1:3.0.7-27.el9", ""},
		{"Rocky: a part with a version of its own, affected", "pkg:rpm/rocky/openssl-part@9.9-1.el9?distro=rocky-9.2&upstream=openssl-3.0.7-20.el9.src.rpm", "9.9-1.el9", "ROCKY-9-SRC"},
		{"Rocky: a part with a version of its own, fixed", "pkg:rpm/rocky/openssl-part@0.1-1.el9?distro=rocky-9.2&upstream=openssl-3.0.7-27.el9.src.rpm", "0.1-1.el9", ""},
		{"Rocky: a source file name that cannot be read", "pkg:rpm/rocky/openssl-libs@3.0.7-20.el9?distro=rocky-9.2&epoch=1&upstream=openssl.src.rpm", "3.0.7-20.el9", "ROCKY-9"},
		{"Rocky: the kernel", "pkg:rpm/rocky/kernel-core@5.14.0-1.el9?distro=rocky-9.2&upstream=kernel-5.14.0-1.el9.src.rpm", "5.14.0-1.el9", "ROCKY-9-KERNEL"},
		{"Rocky: kernel headers, by their own name only", "pkg:rpm/rocky/kernel-headers@5.14.0-1.el9?distro=rocky-9.2&upstream=kernel-5.14.0-1.el9.src.rpm", "5.14.0-1.el9", "ROCKY-9-HEADERS"},
		{"Debian: the kernel", "pkg:deb/debian/linux-image-6.1.0-10-amd64@6.1.38-4?distro=debian-12&upstream=linux", "6.1.38-4", "DEB-12-KERNEL"},
		{"Debian: the kernel's headers for the C library", "pkg:deb/debian/linux-libc-dev@6.1.38-4?distro=debian-12&upstream=linux", "6.1.38-4", ""},
		{"Debian: the kernel's headers for modules", "pkg:deb/debian/linux-headers-6.1.0-10-amd64@6.1.38-4?distro=debian-12&upstream=linux", "6.1.38-4", ""},
		{"Debian: the kernel's build scripts", "pkg:deb/debian/linux-kbuild-6.1@6.1.38-4?distro=debian-12&upstream=linux", "6.1.38-4", ""},
		{"Ubuntu: headers of a kernel flavour", "pkg:deb/ubuntu/linux-aws-headers-5.15.0-1030@5.15.0-1030.34?distro=ubuntu-22.04&upstream=linux-aws", "5.15.0-1030.34", ""},
		{"Debian: a source whose version has no epoch", "pkg:deb/debian/epochal-bin@1%3A2.0-1?distro=debian-12&upstream=epochal%402.0-1", "1:2.0-1", "DEB-12-EPOCH"},
		{"Alma: the epoch is in the version", "pkg:rpm/almalinux/openssl-libs@3.0.7-20.el9?distro=almalinux-9.3&epoch=1", "1:3.0.7-20.el9", "ALMA-9"},
		{"Alma: the epoch decides", "pkg:rpm/almalinux/openssl-libs@3.0.7-20.el9?distro=almalinux-9.3&epoch=2", "3.0.7-20.el9", ""},
		{"Red Hat: the main product of its release", "pkg:rpm/redhat/openssl-libs@3.0.7-20.el9?distro=rhel-9.2&epoch=1", "3.0.7-20.el9", "RHEL-9"},
	}
	for _, mode := range []matcher.Comparison{matcher.CompareEcosystem, matcher.CompareShadow} {
		for _, tc := range cases {
			if mode == matcher.CompareShadow && !strings.HasPrefix(tc.name, "Alpine") {
				continue // the older comparator reads epochs and tildes its own way; the release counts in every mode
			}
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				m := matcher.New(&mockAdvisoryStore{advisories: opensslAdvisories})
				comp := installed(t, tc.purl, tc.version)
				findings, report, err := m.MatchComponentsReport(context.Background(), []domain.SBOMComponent{comp}, matcher.Options{Comparison: mode})
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, f := range findings {
					got = append(got, f.RuleID)
					if f.Location.Package.Purl != comp.Purl || f.Location.Package.InstalledVersion != tc.version {
						t.Errorf("the finding is on %+v, not on the installed package", f.Location.Package)
					}
				}
				sort.Strings(got)
				if strings.Join(got, ",") != tc.want {
					t.Errorf("got %v, want %q", got, tc.want)
				}
				if report.NotCompared != 0 {
					t.Errorf("not compared: %+v", report)
				}
			})
		}
	}
}

// Without a release, or for a distribution the matcher does not know, nothing is guessed, and the report says so.
func TestMatcher_ADistributionPackageThatCannotBeCompared(t *testing.T) {
	advisories := append([]matcher.Advisory{ranged("MGA-9", "Mageia:9", "pkg:rpm/mageia/openssl", "99")}, opensslAdvisories...)
	for _, tc := range []struct {
		name, purl, version, says string
		count                     int
	}{
		{"no release", "pkg:deb/debian/openssl@3.0.17-1~deb12u2", "3.0.17-1~deb12u2", "does not name the release", 3},
		{"a rolling release", "pkg:deb/debian/openssl@3.0.17-1?distro=debian-sid", "3.0.17-1", "does not name the release", 3},
		{"a name alone", "pkg:apk/alpine/openssl@3.1.4-r2?distro=alpine", "3.1.4-r2", "does not name the release", 3},
		{"an unknown distribution", "pkg:rpm/mageia/openssl@3.0.7-1?distro=mageia-9", "3.0.7-1", "not one the matcher knows", 1},
	} {
		for _, mode := range []matcher.Comparison{matcher.CompareLegacy, matcher.CompareShadow, matcher.CompareEcosystem} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				m := matcher.New(&mockAdvisoryStore{advisories: advisories})
				findings, report, err := m.MatchComponentsReport(context.Background(), []domain.SBOMComponent{installed(t, tc.purl, tc.version)}, matcher.Options{Comparison: mode})
				if err != nil || len(findings) != 0 {
					t.Fatalf("%d findings, %v", len(findings), err)
				}
				if report.NotCompared != tc.count || len(report.Samples) != tc.count || !strings.Contains(report.Samples[0].Error, tc.says) {
					t.Errorf("report: %+v", report)
				}
			})
		}
	}
}

// A package of a language is found as before, whatever qualifiers its URL has.
func TestMatcher_ALanguagePackageHasNoRelease(t *testing.T) {
	m := matcher.New(&mockAdvisoryStore{advisories: []matcher.Advisory{
		{ID: "GHSA-1", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "4.17.21", PurlBase: "pkg:npm/lodash"},
		{ID: "GHSA-2", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "4.17.21", PurlBase: "pkg:npm/other"},
	}})
	findings, report, err := m.MatchComponentsReport(context.Background(),
		[]domain.SBOMComponent{installed(t, "pkg:npm/lodash@4.17.20?distro=debian-12&upstream=other", "4.17.20")}, matcher.Options{Comparison: matcher.CompareEcosystem})
	if err != nil || len(findings) != 1 || findings[0].RuleID != "GHSA-1" || report.NotCompared != 0 {
		t.Fatalf("%+v, %+v, %v", findings, report, err)
	}
}

// Two advisories, and the range and the version list of one, that say the same of a package make one finding, with every id and the
// version that fixes it. Another component keeps its own.
func TestMatcher_OneFindingForAPackageAndAVulnerability(t *testing.T) {
	base := "pkg:npm/lodash"
	m := matcher.New(&mockAdvisoryStore{advisories: []matcher.Advisory{
		{ID: "CVE-1", Aliases: []string{"GHSA-1"}, Ecosystem: "npm", RangeType: "VERSIONS", Versions: []string{"4.17.20"}, PurlBase: base},
		{ID: "CVE-1", Aliases: []string{"GHSA-1"}, Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "4.17.21", PurlBase: base},
		{ID: "CVE-1", Aliases: []string{"OTHER-1"}, Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "4.17.22", PurlBase: base},
		{ID: "CVE-2", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", PurlBase: base},
	}})
	a, b := installed(t, "pkg:npm/lodash@4.17.20", "4.17.20"), installed(t, "pkg:npm/lodash@4.17.20", "4.17.20")
	a.Ref, b.Ref = "a", "b"
	findings, err := m.MatchComponentsWith(context.Background(), []domain.SBOMComponent{a, b}, matcher.Options{Comparison: matcher.CompareEcosystem})
	if err != nil || len(findings) != 4 {
		t.Fatalf("%d findings, want two vulnerabilities on two components (%v)", len(findings), err)
	}
	if f := findings[0]; strings.Join(f.VulnIDs, ",") != "CVE-1,GHSA-1,OTHER-1" || f.Location.Package.FixedVersion != "4.17.21" {
		t.Errorf("%v, fixed in %q", f.VulnIDs, f.Location.Package.FixedVersion)
	}
}

// NuGet names have no case, and the SBOM's spelling is not always the advisory's (D216).
func TestMatcher_NuGetNameWithoutCase(t *testing.T) {
	m := matcher.New(&mockAdvisoryStore{advisories: []matcher.Advisory{
		ranged("NET", "NuGet", "pkg:nuget/microsoft.netcore.app.runtime.linux-x64", "8.0.17"),
	}})
	for _, tc := range []struct{ purl, version, want string }{
		{"pkg:nuget/Microsoft.NETCore.App.Runtime.linux-x64@8.0.15", "8.0.15", "NET"},
		{"pkg:nuget/microsoft.netcore.app.runtime.linux-x64@8.0.15", "8.0.15", "NET"},
		{"pkg:nuget/Microsoft.NETCore.App.Runtime.linux-x64@8.0.17", "8.0.17", ""},
	} {
		findings, _, err := m.MatchComponentsReport(context.Background(), []domain.SBOMComponent{installed(t, tc.purl, tc.version)}, matcher.Options{Comparison: matcher.CompareEcosystem})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, f := range findings {
			got += f.RuleID
			if f.Location.Package.Purl != tc.purl {
				t.Errorf("the finding names %q, want the SBOM's own spelling %q", f.Location.Package.Purl, tc.purl)
			}
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.purl, got, tc.want)
		}
	}
}
