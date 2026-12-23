package matcher_test

import (
	"context"
	"errors"
	"testing"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
)

// docs/54 W1: OSV ranges are read with the ecosystem's comparator. Every case of docs/53 section 4 is here; the legacy column says what
// the old comparator decided, so the table also documents why it was replaced.
func TestAffectsInEcosystem(t *testing.T) {
	cases := []struct {
		name    string
		adv     matcher.Advisory
		version string
		want    bool
		legacy  bool // the old comparator's answer, kept to show the difference
	}{
		{
			name:    "debian epoch: 1:2.30-1 is above 2.31 because the epoch wins",
			adv:     matcher.Advisory{Ecosystem: "Debian:12", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.31"},
			version: "1:2.30-1", want: false, legacy: true,
		},
		{
			name:    "maven: 2.0.0.RELEASE is the release, not below it",
			adv:     matcher.Advisory{Ecosystem: "Maven", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0"},
			version: "2.0.0.RELEASE", want: false, legacy: false,
		},
		{
			name:    "maven: a milestone is before the release",
			adv:     matcher.Advisory{Ecosystem: "Maven", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0"},
			version: "2.0.0-M1", want: true, legacy: true,
		},
		{
			name:    "pep 440: 1.0.0rc1 is a pre-release of 1.0.0, so it is affected when 1.0.0 fixes",
			adv:     matcher.Advisory{Ecosystem: "PyPI", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.0.0"},
			version: "1.0.0rc1", want: true, legacy: false,
		},
		{
			name:    "semver: rc10 is after rc9",
			adv:     matcher.Advisory{Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0-rc.10"},
			version: "1.0.0-rc.9", want: true, legacy: false,
		},
		{
			name:    "semver: a plain release in range",
			adv:     matcher.Advisory{Ecosystem: "npm", RangeType: "SEMVER", Introduced: "4.0.0", Fixed: "4.17.21"},
			version: "4.17.20", want: true, legacy: true,
		},
		{
			name:    "last_affected is inclusive",
			adv:     matcher.Advisory{Ecosystem: "PyPI", RangeType: "ECOSYSTEM", Introduced: "1.0", LastAffected: "1.4"},
			version: "1.4", want: true, legacy: true,
		},
		{
			name:    "fixed is exclusive",
			adv:     matcher.Advisory{Ecosystem: "PyPI", RangeType: "ECOSYSTEM", Introduced: "1.0", Fixed: "1.4"},
			version: "1.4", want: false, legacy: false,
		},
		{
			name:    "VERSIONS lists exact versions, compared by the ecosystem (1.0 is 1.0.0 in PyPI)",
			adv:     matcher.Advisory{Ecosystem: "PyPI", RangeType: "VERSIONS", Versions: []string{"1.0", "1.2"}},
			version: "1.0.0", want: true, legacy: true,
		},
		{
			name:    "alpine: -r revisions order",
			adv:     matcher.Advisory{Ecosystem: "Alpine:v3.19", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.2.3-r2"},
			version: "1.2.3-r10", want: false, legacy: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.adv.AffectsInEcosystem(c.version)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Fatalf("ecosystem comparator: affected=%v, want %v", got, c.want)
			}
			if legacy := c.adv.Affects(c.version); legacy != c.legacy {
				t.Fatalf("the legacy column is stale: the old comparator says %v, the table says %v", legacy, c.legacy)
			}
		})
	}
}

// A version the scheme cannot read decides nothing: it is reported as not compared, never matched as 0.
func TestAffectsInEcosystem_NotCompared(t *testing.T) {
	cases := []matcher.Advisory{
		{Ecosystem: "", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.0"},              // no ecosystem
		{Ecosystem: "NoSuchEcosystem", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1"}, // unknown ecosystem
	}
	for i, adv := range cases {
		if _, err := adv.AffectsInEcosystem("1.0"); !errors.Is(err, matcher.ErrNotCompared) {
			t.Errorf("case %d: want ErrNotCompared, got %v", i, err)
		}
	}
}

func TestParseComparison(t *testing.T) {
	for in, want := range map[string]matcher.Comparison{"": matcher.CompareEcosystem, "Shadow": matcher.CompareShadow, "legacy": matcher.CompareLegacy, "ecosystem": matcher.CompareEcosystem} {
		got, err := matcher.ParseComparison(in)
		if err != nil || got != want {
			t.Errorf("ParseComparison(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := matcher.ParseComparison("strict"); err == nil {
		t.Error("an unknown mode must be refused")
	}
}

// The three modes over the same component and advisory, where the comparators disagree (the Debian epoch case).
func TestMatchComponentsReport_Modes(t *testing.T) {
	adv := matcher.Advisory{ID: "DSA-1", Ecosystem: "Debian:12", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.31",
		PurlBase: "pkg:deb/debian/glibc", Severity: "HIGH"}
	unknown := matcher.Advisory{ID: "X-1", Ecosystem: "NoSuchEcosystem", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "9",
		PurlBase: "pkg:generic/thing", Severity: "HIGH"}
	store := &mockAdvisoryStore{advisories: []matcher.Advisory{adv, unknown}}
	comps := []domain.SBOMComponent{
		{Purl: "pkg:deb/debian/glibc@1:2.30-1?distro=debian-12", PurlBase: "pkg:deb/debian/glibc", Name: "glibc", Version: "1:2.30-1"},
		{Purl: "pkg:generic/thing@1.0", PurlBase: "pkg:generic/thing", Name: "thing", Version: "1.0"},
	}
	m := matcher.New(store)
	ctx := context.Background()

	// legacy: the old decision, nothing reported.
	f, r, err := m.MatchComponentsReport(ctx, comps, matcher.Options{Comparison: matcher.CompareLegacy})
	if err != nil || len(f) != 2 || r.Disagreements != 0 || r.NotCompared != 0 {
		t.Fatalf("legacy: %d findings, %+v, %v", len(f), r, err)
	}
	// shadow: still the old findings, and both differences reported with samples.
	f, r, err = m.MatchComponentsReport(ctx, comps, matcher.Options{Comparison: matcher.CompareShadow})
	if err != nil || len(f) != 2 {
		t.Fatalf("shadow must not change findings: %d, %v", len(f), err)
	}
	if r.Compared != 2 || r.Disagreements != 1 || r.NotCompared != 1 || len(r.Samples) != 2 {
		t.Fatalf("shadow report: %+v", r)
	}
	// ecosystem: the epoch puts glibc out of range, and the unreadable one is not matched by a guess.
	f, r, err = m.MatchComponentsReport(ctx, comps, matcher.Options{Comparison: matcher.CompareEcosystem})
	if err != nil || len(f) != 0 {
		t.Fatalf("ecosystem: want no finding, got %d (%v)", len(f), err)
	}
	if r.NotCompared != 1 {
		t.Fatalf("ecosystem report: %+v", r)
	}
}
