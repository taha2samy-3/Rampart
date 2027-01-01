package matcher

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// Version comparison per ecosystem (docs/54 W1, D157). The comparator of version.go reads every ecosystem the same way and counts a
// part it cannot read as a number as 0, so deb epochs, Maven qualifiers, PEP 440 pre-releases and "rc10" against "rc9" came out
// wrong (docs/53 section 4). The ranges in vulnerability_affected are OSV's, and since D275 the NVD's for
// packages of known registries, so they are read with OSV's own comparators
// (github.com/google/osv-scalibr/semantic, Apache-2.0): a range then means what its publisher meant.

// Comparison chooses how the matcher compares versions.
type Comparison string

const (
	// CompareLegacy decides with the old comparator (version.go). Kept for one release, as the fallback of a bad switch.
	CompareLegacy Comparison = "legacy"
	// CompareShadow decides with the old comparator and also runs the ecosystem comparator, reporting where they disagree and what
	// it could not compare. Findings are the old ones (docs/54 Q2).
	CompareShadow Comparison = "shadow"
	// CompareEcosystem decides with the ecosystem comparator. A version it cannot read decides nothing: it is reported as not
	// compared, never matched by a guess.
	CompareEcosystem Comparison = "ecosystem"
)

// ParseComparison reads a configuration value; empty is the default, ecosystem.
func ParseComparison(s string) (Comparison, error) {
	switch c := Comparison(strings.ToLower(strings.TrimSpace(s))); c {
	case "":
		return CompareEcosystem, nil
	case CompareLegacy, CompareShadow, CompareEcosystem:
		return c, nil
	default:
		return "", fmt.Errorf("version comparison %q: want legacy, shadow or ecosystem", s)
	}
}

// ErrNotCompared says a version or a range bound could not be read under the advisory's scheme.
var ErrNotCompared = errors.New("version could not be compared")

// schemeOf is the OSV ecosystem whose comparator reads a range. A SEMVER range is SemVer 2.0 whatever the ecosystem (OSV schema,
// "affected[].ranges[].type"); an ECOSYSTEM or VERSIONS range is read by its ecosystem, release suffix included (Debian:12).
func schemeOf(a Advisory) string {
	if strings.EqualFold(a.RangeType, "SEMVER") {
		return "npm" // the semantic package reads npm versions as SemVer 2.0
	}
	return a.Ecosystem
}

// compareIn compares version with bound in the scheme: -1, 0 or 1.
func compareIn(scheme, version, bound string) (int, error) {
	v, err := semantic.Parse(version, scheme)
	if err != nil {
		return 0, fmt.Errorf("%w: %q in %s: %v", ErrNotCompared, version, scheme, err)
	}
	c, err := v.CompareStr(bound)
	if err != nil {
		return 0, fmt.Errorf("%w: bound %q in %s: %v", ErrNotCompared, bound, scheme, err)
	}
	return c, nil
}

// AffectsInEcosystem reports whether the version falls in the advisory's range, read with the ecosystem's comparator. The rules are
// OSV's: introduced is inclusive ("0" is the start of time), fixed is exclusive, last_affected is inclusive, a VERSIONS range lists
// exact versions.
func (a Advisory) AffectsInEcosystem(version string) (bool, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return false, nil
	}
	scheme := schemeOf(a)
	if scheme == "" {
		return false, fmt.Errorf("%w: the advisory names no ecosystem", ErrNotCompared)
	}
	if strings.EqualFold(a.RangeType, "VERSIONS") {
		for _, v := range a.Versions {
			c, err := compareIn(scheme, version, v)
			if err != nil {
				return false, err
			}
			if c == 0 {
				return true, nil
			}
		}
		return false, nil
	}
	if a.Introduced != "" && a.Introduced != "0" {
		c, err := compareIn(scheme, version, a.Introduced)
		if err != nil {
			return false, err
		}
		if c < 0 {
			return false, nil
		}
	}
	switch {
	case a.Fixed != "":
		c, err := compareIn(scheme, version, a.Fixed)
		if err != nil {
			return false, err
		}
		return c < 0, nil
	case a.LastAffected != "":
		c, err := compareIn(scheme, version, a.LastAffected)
		if err != nil {
			return false, err
		}
		return c <= 0, nil
	}
	return true, nil
}

// Disagreement is one component and advisory where the two comparators decide differently, or where the ecosystem comparator could
// not decide.
type Disagreement struct {
	Advisory          string `json:"advisory"`
	Ecosystem         string `json:"ecosystem"`
	Purl              string `json:"purl"`
	Version           string `json:"version"`
	Legacy            bool   `json:"legacy"`
	EcosystemDecision bool   `json:"ecosystem_decision"`
	Error             string `json:"error,omitempty"`
}

// Report says how the comparison went for one match: how many component and advisory pairs were compared, how many the two
// comparators decided differently, and how many the ecosystem comparator could not read. Samples holds the first few of both.
type Report struct {
	Mode          Comparison     `json:"mode"`
	Compared      int            `json:"compared"`
	Disagreements int            `json:"disagreements"`
	NotCompared   int            `json:"not_compared"`
	Samples       []Disagreement `json:"samples,omitempty"`
}

const maxSamples = 20

func (r *Report) sample(d Disagreement) {
	if len(r.Samples) < maxSamples {
		r.Samples = append(r.Samples, d)
	}
}

// notCompared counts an advisory that nothing could be said about, because of what the component does not tell.
func (r *Report) notCompared(adv Advisory, purl, version string, err error) {
	r.Compared++
	r.NotCompared++
	r.sample(Disagreement{Advisory: adv.ID, Ecosystem: adv.Ecosystem, Purl: purl, Version: version, Error: err.Error()})
}

// decide applies the mode to one component version and advisory, and counts what it saw.
func (r *Report) decide(adv Advisory, purl, version string) bool {
	r.Compared++
	legacy := adv.Affects(version)
	if r.Mode == CompareLegacy {
		return legacy
	}
	eco, err := adv.AffectsInEcosystem(version)
	d := Disagreement{Advisory: adv.ID, Ecosystem: adv.Ecosystem, Purl: purl, Version: version, Legacy: legacy, EcosystemDecision: eco}
	switch {
	case err != nil:
		r.NotCompared++
		d.Error = err.Error()
		r.sample(d)
	case eco != legacy:
		r.Disagreements++
		r.sample(d)
	}
	if r.Mode == CompareShadow {
		return legacy
	}
	return err == nil && eco
}
