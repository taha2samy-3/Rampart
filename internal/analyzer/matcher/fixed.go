package matcher

import (
	"slices"

	"rampart/internal/domain"
)

// AdvisoryBases are the package URLs, without version, that advisories may know the component by, sorted.
func AdvisoryBases(c domain.SBOMComponent) []string {
	if c.PurlBase == "" {
		return nil
	}
	var out []string
	for base := range targetsOf(c) {
		out = append(out, base)
	}
	slices.Sort(out)
	return out
}

// FixedVersion is the lowest version that ends a range the component is in, or "" when the advisories name none. The advisories are
// those of one vulnerability. They are read as the matcher reads them: by the rules of their ecosystem, for the component's own
// release of a distribution, and against the source package's version when that is what they name. What cannot be compared names no fix.
//
// A range that the component is in and that has no end says that no version is fixed. It stands against a fix that another
// publisher names, because a version shown as the fix is one that people upgrade to.
func FixedVersion(c domain.SBOMComponent, advisories []Advisory) string {
	if c.PurlBase == "" || c.Version == "" {
		return ""
	}
	targets := targetsOf(c)
	best := ""
	for _, a := range advisories {
		t, ok := targets[a.PurlBase]
		if !ok || a.RangeType == "VERSIONS" { // a list of versions says nothing about the version after them
			continue
		}
		if about, err := t.applies(a); err != nil || !about {
			continue
		}
		bounds := t.boundsFor(a)
		if in, err := bounds.AffectsInEcosystem(t.version); err != nil || !in {
			continue
		}
		switch {
		case a.Fixed == "" && a.LastAffected == "":
			return ""
		case a.Fixed == "":
			continue
		case best == "":
			best = a.Fixed
			continue
		}
		if order, err := compareIn(schemeOf(a), a.Fixed, best); err == nil && order < 0 {
			best = a.Fixed
		}
	}
	return best
}
