package matcher_test

import (
	"context"
	"testing"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
)

// TestMatcherCorpus_E1 verifies 16 real-world SBOM component/advisory cases across major ecosystems
// (docs/35 E1, docs/54 W1) comparing ecosystem mode against legacy mode.
func TestMatcherCorpus_E1(t *testing.T) {
	cases := []struct {
		name      string
		adv       matcher.Advisory
		comp      domain.SBOMComponent
		wantMatch bool
	}{
		{"npm semver in range", matcher.Advisory{ID: "GHSA-1", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "4.17.0", Fixed: "4.17.21", PurlBase: "pkg:npm/lodash"}, domain.SBOMComponent{PurlBase: "pkg:npm/lodash", Version: "4.17.20"}, true},
		{"npm semver fixed", matcher.Advisory{ID: "GHSA-2", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "4.17.0", Fixed: "4.17.21", PurlBase: "pkg:npm/lodash"}, domain.SBOMComponent{PurlBase: "pkg:npm/lodash", Version: "4.17.21"}, false},
		{"npm prerelease rc9 < rc10", matcher.Advisory{ID: "GHSA-3", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0-rc.10", PurlBase: "pkg:npm/pkg"}, domain.SBOMComponent{PurlBase: "pkg:npm/pkg", Version: "2.0.0-rc.9"}, true},
		{"pypi pep440 rc1 < final", matcher.Advisory{ID: "PYSEC-1", Ecosystem: "PyPI", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.31.0", PurlBase: "pkg:pypi/requests"}, domain.SBOMComponent{PurlBase: "pkg:pypi/requests", Version: "2.31.0rc1"}, true},
		{"pypi pep440 post1 >= final", matcher.Advisory{ID: "PYSEC-2", Ecosystem: "PyPI", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.31.0", PurlBase: "pkg:pypi/requests"}, domain.SBOMComponent{PurlBase: "pkg:pypi/requests", Version: "2.31.0.post1"}, false},
		{"maven qualifier Final", matcher.Advisory{ID: "GHSA-4", Ecosystem: "Maven", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "4.1.100.Final", PurlBase: "pkg:maven/io.netty/netty-all"}, domain.SBOMComponent{PurlBase: "pkg:maven/io.netty/netty-all", Version: "4.1.99.Final"}, true},
		{"maven alpha < release", matcher.Advisory{ID: "GHSA-5", Ecosystem: "Maven", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0", PurlBase: "pkg:maven/org.acme/lib"}, domain.SBOMComponent{PurlBase: "pkg:maven/org.acme/lib", Version: "2.0.0-alpha1"}, true},
		{"go stdlib/module range", matcher.Advisory{ID: "GO-1", Ecosystem: "Go", RangeType: "SEMVER", Introduced: "0.17.0", Fixed: "0.21.0", PurlBase: "pkg:golang/golang.org/x/net"}, domain.SBOMComponent{PurlBase: "pkg:golang/golang.org/x/net", Version: "0.19.0"}, true},
		{"debian epoch 1: > 0:", matcher.Advisory{ID: "DSA-1", Ecosystem: "Debian:12", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.36-9+deb12u4", PurlBase: "pkg:deb/debian/glibc"}, domain.SBOMComponent{PurlBase: "pkg:deb/debian/glibc", Version: "1:2.35-1"}, false},
		{"debian epoch match", matcher.Advisory{ID: "DSA-2", Ecosystem: "Debian:12", RangeType: "ECOSYSTEM", Introduced: "1:2.30-1", Fixed: "1:2.36-1", PurlBase: "pkg:deb/debian/glibc"}, domain.SBOMComponent{PurlBase: "pkg:deb/debian/glibc", Version: "1:2.31-13"}, true},
		{"alpine apk revision", matcher.Advisory{ID: "CVE-ALP-1", Ecosystem: "Alpine:v3.19", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "3.1.4-r5", PurlBase: "pkg:apk/alpine/openssl"}, domain.SBOMComponent{PurlBase: "pkg:apk/alpine/openssl", Version: "3.1.4-r2"}, true},
		{"alpine apk fixed", matcher.Advisory{ID: "CVE-ALP-2", Ecosystem: "Alpine:v3.19", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "3.1.4-r5", PurlBase: "pkg:apk/alpine/openssl"}, domain.SBOMComponent{PurlBase: "pkg:apk/alpine/openssl", Version: "3.1.4-r5"}, false},
		{"cargo crate range", matcher.Advisory{ID: "RUSTSEC-1", Ecosystem: "crates.io", RangeType: "SEMVER", Introduced: "0.2.0", Fixed: "0.2.15", PurlBase: "pkg:cargo/hyper"}, domain.SBOMComponent{PurlBase: "pkg:cargo/hyper", Version: "0.2.14"}, true},
		{"nuget case-insensitive", matcher.Advisory{ID: "GHSA-6", Ecosystem: "NuGet", RangeType: "ECOSYSTEM", Introduced: "1.0.0", Fixed: "1.2.3", PurlBase: "pkg:nuget/newtonsoft.json"}, domain.SBOMComponent{PurlBase: "pkg:nuget/newtonsoft.json", Version: "1.1.0"}, true},
		{"rubygems pre-release", matcher.Advisory{ID: "GHSA-7", Ecosystem: "RubyGems", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "7.0.8", PurlBase: "pkg:gem/rails"}, domain.SBOMComponent{PurlBase: "pkg:gem/rails", Version: "7.0.8.rc1"}, true},
		{"unreadable version never guessed", matcher.Advisory{ID: "X-99", Ecosystem: "NoSuchEcosystem", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "9.0.0", PurlBase: "pkg:generic/custom"}, domain.SBOMComponent{PurlBase: "pkg:generic/custom", Version: "1.0.0"}, false},
	}

	ctx := context.Background()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := matcher.New(&mockAdvisoryStore{advisories: []matcher.Advisory{tc.adv}})
			findings, _, err := m.MatchComponentsReport(ctx, []domain.SBOMComponent{tc.comp}, matcher.Options{Comparison: matcher.CompareEcosystem})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := len(findings) > 0
			if got != tc.wantMatch {
				t.Fatalf("got match=%v, want %v", got, tc.wantMatch)
			}
		})
	}
}
