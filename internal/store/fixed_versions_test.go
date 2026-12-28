package store

import (
	"testing"

	"rampart/internal/analyzer/matcher"
)

func TestPickFixedVersions(t *testing.T) {
	advisories := []matcher.Advisory{
		{ID: "CVE-2026-154395", PurlBase: "pkg:npm/fastify", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "0", Fixed: "5.12.10"},
		{ID: "CVE-2026-154395", PurlBase: "pkg:npm/fastify", Ecosystem: "npm", RangeType: "SEMVER", Introduced: "4.0.0", Fixed: "4.29.1"},
	}
	k5 := FixedVersionKey{VulnerabilityID: "CVE-2026-154395", PurlBase: "pkg:npm/fastify", InstalledVersion: "5.12.9"}
	k4 := FixedVersionKey{VulnerabilityID: "CVE-2026-154395", PurlBase: "pkg:npm/fastify", InstalledVersion: "4.12.0"}
	kPatched := FixedVersionKey{VulnerabilityID: "CVE-2026-154395", PurlBase: "pkg:npm/fastify", InstalledVersion: "5.12.10"}
	kWolfi := FixedVersionKey{VulnerabilityID: "CVE-2026-154395", PurlBase: "pkg:apk/wolfi/fastify", InstalledVersion: "5.12.9"}

	got := pickFixedVersions([]FixedVersionKey{k5, k4, kPatched, kWolfi}, func(vid, purl string) []matcher.Advisory {
		if vid == "CVE-2026-154395" && purl == "pkg:npm/fastify" {
			return advisories
		}
		return nil
	})
	if got[k5] != "5.12.10" {
		t.Errorf("k5 = %q, want 5.12.10", got[k5])
	}
	if got[k4] != "4.29.1" {
		t.Errorf("k4 = %q, want 4.29.1 (lowest matching fix > installed)", got[k4])
	}
	if got[kPatched] != "" {
		t.Errorf("kPatched = %q, want empty", got[kPatched])
	}
	if got[kWolfi] != "" {
		t.Errorf("kWolfi = %q, want empty (never apply upstream npm fix to apk/wolfi)", got[kWolfi])
	}
}
