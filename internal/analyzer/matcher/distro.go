package matcher

import (
	"errors"
	"fmt"
	"strings"

	"github.com/package-url/packageurl-go"

	"rampart/internal/domain"
	"rampart/internal/normalize"
)

// A package of a Linux distribution is not matched by its name and version alone (D214):
//
//   - The same version is affected in one release and not in another, so OSV has an ecosystem for each: Debian:12, Alpine:v3.19,
//     Ubuntu:22.04:LTS. The release of a component is in the `distro` qualifier of its package URL.
//   - Debian, Ubuntu and Alpine publish advisories for the source package (openssl), while an SBOM lists what is installed (libssl3).
//     The source is in the `upstream` qualifier, with its own version when that differs. Rocky's advisories mostly name the source
//     too, and the qualifier of an RPM is the file name of its source package.
//   - A package of kernel headers is built from the kernel's source and holds none of its code, so the kernel's advisories are not
//     about it (D216).
//
// Both qualifiers are written by the tool that made the SBOM. When the release is not there, nothing is guessed: the component is
// reported as not compared.

var errNoRelease = errors.New("the package URL does not name the release of the distribution")

// distroFamily is one distribution as the package URLs and OSV name it.
type distroFamily struct {
	ecosystem string // OSV's name, without the release
	namespace string // of OSV's package URLs
	// source: the advisories name source packages. both: they may name either.
	source, both bool
	// release says whether an OSV ecosystem, without the family's name, is the component's release. nil: there are no releases.
	release func(advisory, component string) bool
}

var (
	debian = &distroFamily{ecosystem: "Debian", namespace: "debian", source: true, release: sameMajor}
	ubuntu = &distroFamily{ecosystem: "Ubuntu", namespace: "ubuntu", source: true, release: sameUbuntu}
	alpine = &distroFamily{ecosystem: "Alpine", namespace: "alpine", source: true, release: sameAlpine}
	rocky  = &distroFamily{ecosystem: "Rocky Linux", namespace: "rocky-linux", both: true, release: sameMajor}
	alma   = &distroFamily{ecosystem: "AlmaLinux", namespace: "almalinux", release: sameMajor}
	redhat = &distroFamily{ecosystem: "Red Hat", namespace: "redhat", release: sameRedHat}
)

// distroFamilies are the distributions the matcher knows, by the type and the namespace of the component's package URL.
var distroFamilies = map[string]*distroFamily{
	"deb/debian":      debian,
	"deb/ubuntu":      ubuntu,
	"apk/alpine":      alpine,
	"apk/wolfi":       {ecosystem: "Wolfi", namespace: "wolfi", both: true},
	"apk/chainguard":  {ecosystem: "Chainguard", namespace: "chainguard", both: true},
	"rpm/rocky":       rocky,
	"rpm/rocky-linux": rocky,
	"rpm/alma":        alma,
	"rpm/almalinux":   alma,
	"rpm/redhat":      redhat,
	"rpm/rhel":        redhat,
}

// codenames are the releases that a package URL may name by word. OSV names them by number.
var codenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
	"bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "questing": "25.10",
}

// target is a component under one of the names that advisories may know it by.
type target struct {
	comp    domain.SBOMComponent
	version string // compared with the ranges: the source's own version, when the component is found by its source
	// distro is set for a package of a distribution; family is nil when the matcher does not know the distribution.
	distro  bool
	family  *distroFamily
	release string
	// noEpoch: the version is a source RPM's, whose file name leaves the epoch out, so the epoch of a bound says nothing about it.
	noEpoch bool
}

// targetsOf gives the package URLs, without version, to look the component up by.
func targetsOf(c domain.SBOMComponent) map[string]target {
	plain := map[string]target{c.PurlBase: {comp: c, version: c.Version}}
	p, err := packageurl.FromString(strings.TrimSpace(c.Purl))
	if err == nil && p.Type == packageurl.TypeNuget {
		return map[string]target{normalize.AdvisoryPurlBase(c.PurlBase): plain[c.PurlBase]}
	}
	if err != nil || (p.Type != "deb" && p.Type != "apk" && p.Type != "rpm") {
		return plain
	}
	q := p.Qualifiers.Map()
	family := distroFamilies[p.Type+"/"+strings.ToLower(p.Namespace)]
	t := target{comp: c, version: withEpoch(c.Version, q["epoch"]), distro: true, family: family, release: releaseOf(q["distro"])}
	if family == nil {
		return map[string]target{c.PurlBase: t}
	}
	base := func(name string) string {
		return packageurl.NewPackageURL(p.Type, family.namespace, name, "", nil, "").ToString()
	}
	source, sourceVersion := sourceOf(p.Type, q["upstream"])
	if source == "" || (!family.source && !family.both) {
		return map[string]target{base(p.Name): t}
	}
	src := t
	switch {
	case sourceVersion == "":
	case p.Type != "rpm":
		src.version = sourceVersion
	case sourceVersion != withoutEpoch(t.version): // a part with a version of its own, whose epoch is not the source's either
		src.version, src.noEpoch = sourceVersion, true
	}
	out := map[string]target{}
	if !kernelHeaders(p.Type, p.Name, source) {
		out[base(source)] = src
	}
	if family.both && source != p.Name {
		out[base(p.Name)] = t
	}
	return out
}

// sourceOf reads the `upstream` qualifier: openssl or openssl@3.0.17-1, and for an RPM openssl-3.0.7-20.el9.src.rpm.
func sourceOf(purlType, upstream string) (name, version string) {
	if purlType != "rpm" {
		name, version, _ = strings.Cut(upstream, "@")
		return name, version
	}
	file, ok := strings.CutSuffix(upstream, ".rpm")
	if !ok {
		return upstream, ""
	}
	nvr := strings.TrimSuffix(strings.TrimSuffix(file, ".src"), ".nosrc")
	release := strings.LastIndexByte(nvr, '-')
	if release <= 0 {
		return "", ""
	}
	v := strings.LastIndexByte(nvr[:release], '-')
	if v <= 0 {
		return "", ""
	}
	return nvr[:v], nvr[v+1:]
}

// kernelHeaders says whether a package built from the kernel's source holds header files or build scripts only. These are the
// packages that Grype leaves out too (its --match-upstream-kernel-headers is off by default).
func kernelHeaders(purlType, name, source string) bool {
	switch purlType {
	case "rpm":
		return name == "kernel-headers" && source == "kernel"
	case "deb":
		return strings.HasPrefix(source, "linux") && (name == "linux-libc-dev" || strings.HasPrefix(name, "linux-kbuild-") ||
			(strings.HasPrefix(name, "linux-") && strings.Contains(name, "-headers-")))
	}
	return false
}

// withoutEpoch removes the epoch of a version that has one.
func withoutEpoch(version string) string {
	if epoch, rest, ok := strings.Cut(version, ":"); ok && epoch != "" && strings.Trim(epoch, "0123456789") == "" {
		return rest
	}
	return version
}

// boundsFor gives the advisory as the target can be compared with it.
func (t target) boundsFor(a Advisory) Advisory {
	if t.noEpoch {
		a.Introduced, a.Fixed, a.LastAffected = withoutEpoch(a.Introduced), withoutEpoch(a.Fixed), withoutEpoch(a.LastAffected)
	}
	return a
}

// withEpoch puts the epoch of the package URL's qualifier before a version that has none.
func withEpoch(version, epoch string) string {
	if version == "" || epoch == "" || epoch == "0" || strings.Contains(version, ":") {
		return version
	}
	return epoch + ":" + version
}

// releaseOf reads the distro qualifier: debian-12, debian-12.5, alpine-3.19.1, ubuntu-22.04, rocky-9.3, a code name, or the number
// alone (Trivy, for Alpine).
func releaseOf(distro string) string {
	distro = strings.ToLower(strings.TrimSpace(distro))
	r := distro[strings.LastIndexByte(distro, '-')+1:]
	if n, ok := codenames[r]; ok {
		return n
	}
	if r == "" || r[0] < '0' || r[0] > '9' {
		return ""
	}
	return r
}

// applies says whether the advisory is about the component's distribution and release. An advisory of another release is not about
// it; ErrNotCompared says that the release is not known.
func (t target) applies(a Advisory) (bool, error) {
	if !t.distro {
		return true, nil
	}
	if t.family == nil {
		return false, fmt.Errorf("%w: the distribution of %s is not one the matcher knows", ErrNotCompared, t.comp.Purl)
	}
	name, release, _ := strings.Cut(a.Ecosystem, ":")
	if name != t.family.ecosystem {
		return false, nil
	}
	if t.family.release == nil {
		return true, nil
	}
	if t.release == "" {
		return false, fmt.Errorf("%w: %w", ErrNotCompared, errNoRelease)
	}
	return t.family.release(release, t.release), nil
}

func majorOf(v string) string {
	m, _, _ := strings.Cut(v, ".")
	return m
}

// sameMajor: Debian:12 is 12.5, Rocky Linux:9 is 9.3.
func sameMajor(advisory, component string) bool { return majorOf(advisory) == majorOf(component) }

// sameUbuntu: Ubuntu:22.04:LTS is 22.04. Ubuntu:Pro:... lists fixes that only subscribers get, and is not compared with.
func sameUbuntu(advisory, component string) bool {
	return strings.TrimSuffix(advisory, ":LTS") == component
}

// sameAlpine: Alpine:v3.19 is 3.19.1.
func sameAlpine(advisory, component string) bool {
	a := strings.TrimPrefix(advisory, "v")
	return component == a || strings.HasPrefix(component, a+".")
}

// sameRedHat: Red Hat:enterprise_linux:9::baseos is 9.3. Other products (extended support, layered products) have their own builds.
func sameRedHat(advisory, component string) bool {
	parts := strings.Split(advisory, ":")
	return len(parts) >= 2 && parts[0] == "enterprise_linux" && majorOf(parts[1]) == majorOf(component)
}
