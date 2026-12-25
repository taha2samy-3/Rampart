package matcher

import (
	"context"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/normalize"
)

func TestGapOf(t *testing.T) {
	loaded := NewLoaded([]string{"npm", "Go", "NuGet", "Bitnami", "Wolfi", "Debian:12", "Debian:11", "Alpine:v3.19", "Ubuntu:22.04:LTS", "Ubuntu:Pro:16.04:LTS", "Red Hat:enterprise_linux:9::baseos"})
	for _, c := range []struct{ purl, version, reason, ecosystem, release string }{
		{"pkg:npm/axios@1.0.0", "1.0.0", "", "", ""},
		{"pkg:npm/%40babel/core@7.0.0", "7.0.0", "", "", ""},
		{"pkg:nuget/Newtonsoft.Json@13.0.1", "13.0.1", "", "", ""},
		{"pkg:bitnami/redis@7.0.0", "7.0.0", "", "", ""},
		{"pkg:gem/rails@7.0.0", "7.0.0", GapNoData, "RubyGems", ""},
		{"pkg:composer/laravel/framework@10.0.0", "10.0.0", GapNoData, "Packagist", ""},
		{"pkg:npm/axios", "", GapNoVersion, "", ""},
		{"pkg:gem/rails", "", GapNoData, "RubyGems", ""}, // what an administrator can change comes first
		{"pkg:github/actions/checkout@v4", "v4", GapUnsupported, "", ""},
		{"pkg:generic/openssl@3.0.0", "3.0.0", GapUnsupported, "", ""},
		{"", "1.0.0", GapUnsupported, "", ""},
		{"not a package url", "1.0.0", GapUnsupported, "", ""},
		// a distribution: by its release
		{"pkg:deb/debian/libssl3@3.0.17?distro=debian-12", "3.0.17", "", "", ""},
		{"pkg:deb/debian/libssl3@3.0.17?distro=bookworm", "3.0.17", "", "", ""},
		{"pkg:deb/debian/libssl3@3.0.17?distro=debian-13", "3.0.17", GapNoData, "Debian", "13"},
		{"pkg:deb/debian/libssl3@3.0.17", "3.0.17", GapNoRelease, "Debian", ""},
		{"pkg:apk/alpine/musl@1.2.4?distro=alpine-3.19.1", "1.2.4", "", "", ""},
		{"pkg:apk/alpine/musl@1.2.4?distro=alpine-3.1", "1.2.4", GapNoData, "Alpine", "3.1"},
		{"pkg:apk/wolfi/busybox@1.36", "1.36", "", "", ""}, // has no releases
		{"pkg:apk/chainguard/busybox@1.36", "1.36", GapNoData, "Chainguard", ""},
		{"pkg:deb/ubuntu/bash@5.1?distro=ubuntu-22.04", "5.1", "", "", ""},
		{"pkg:deb/ubuntu/bash@4.3?distro=ubuntu-16.04", "4.3", GapNoData, "Ubuntu", "16.04"}, // only the paid fixes are there
		{"pkg:rpm/redhat/bash@5.1?distro=rhel-9.3", "5.1", "", "", ""},
		{"pkg:rpm/rocky/bash@5.1", "5.1", GapNoData, "Rocky Linux", ""}, // not loaded at all: the release would change nothing
		{"pkg:rpm/fedora/bash@5.1?distro=fedora-40", "5.1", GapUnsupported, "", ""},
	} {
		got := loaded.GapOf(domain.SBOMComponent{Purl: c.purl, Version: c.version})
		if got == nil {
			got = &Gap{}
		}
		if want := (Gap{c.reason, c.ecosystem, c.release}); *got != want {
			t.Errorf("%q: %+v, want %+v", c.purl, *got, want)
		}
	}
	if g := NewLoaded(nil).GapOf(domain.SBOMComponent{Purl: "pkg:npm/axios@1.0.0", Version: "1.0.0"}); g == nil || g.Reason != GapNoData {
		t.Errorf("with nothing loaded: %+v", g)
	}
}

type oneAdvisory struct{ a Advisory }

func (s oneAdvisory) FindCandidatesByPurlBase(_ context.Context, bases []string) ([]Advisory, error) {
	for _, b := range bases {
		if b == s.a.PurlBase {
			return []Advisory{s.a}, nil
		}
	}
	return nil, nil
}

// GapOf must agree with the matcher: a vulnerable package without a gap is found, and one with a gap is not.
func TestGapOf_AgreesWithTheMatcher(t *testing.T) {
	for _, c := range []struct{ purl, version, ecosystem, base string }{
		{"pkg:npm/axios@1.0.0", "1.0.0", "npm", "pkg:npm/axios"},
		{"pkg:nuget/Newtonsoft.Json@1.0.0", "1.0.0", "NuGet", "pkg:nuget/newtonsoft.json"},
		{"pkg:gem/rails@1.0.0", "1.0.0", "RubyGems", "pkg:gem/rails"},
		{"pkg:deb/debian/libssl3@1.0.0?distro=debian-12&upstream=openssl", "1.0.0", "Debian:12", "pkg:deb/debian/openssl"},
		{"pkg:deb/debian/libssl3@1.0.0?distro=debian-13&upstream=openssl", "1.0.0", "Debian:12", "pkg:deb/debian/openssl"},
		{"pkg:deb/debian/libssl3@1.0.0?upstream=openssl", "1.0.0", "Debian:12", "pkg:deb/debian/openssl"},
		{"pkg:apk/alpine/musl@1.0.0?distro=3.19.1", "1.0.0", "Alpine:v3.19", "pkg:apk/alpine/musl"},
		{"pkg:apk/wolfi/busybox@1.0.0", "1.0.0", "Wolfi", "pkg:apk/wolfi/busybox"},
		{"pkg:rpm/fedora/bash@1.0.0?distro=fedora-40", "1.0.0", "Red Hat:enterprise_linux:9", "pkg:rpm/redhat/bash"},
		{"pkg:npm/axios", "", "npm", "pkg:npm/axios"},
	} {
		_, base, _ := normalize.CanonicalPURL(c.purl)
		comp := domain.SBOMComponent{Ref: "r", Name: "n", Purl: c.purl, PurlBase: base, Version: c.version}
		adv := Advisory{ID: "CVE-2099-1", PurlBase: c.base, Ecosystem: c.ecosystem, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0"}
		found, err := New(oneAdvisory{adv}).MatchComponents(context.Background(), []domain.SBOMComponent{comp})
		if err != nil {
			t.Fatal(err)
		}
		if gap := NewLoaded([]string{c.ecosystem}).GapOf(comp); (gap == nil) != (len(found) == 1) {
			t.Errorf("%s: gap %+v, and the matcher found %d", c.purl, gap, len(found))
		}
	}
}
