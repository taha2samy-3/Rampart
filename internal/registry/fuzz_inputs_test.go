package registry

import (
	"slices"
	"testing"
)

// A purl comes from an SBOM a tenant uploads; a version from a registry's answer. Neither is trusted.

func FuzzPackageOfPurl(f *testing.F) {
	for _, s := range []string{
		"pkg:npm/%40acme/core@1.2.3", "pkg:pypi/requests@2.31.0", "pkg:maven/org.apache/commons-lang3@3.12.0",
		"pkg:golang/github.com/acme/x@v1.0.0", "pkg:cargo/serde@1", "pkg:nuget/Newtonsoft.Json@13.0.1",
		"pkg:gem/rails@7.1.0", "pkg:deb/debian/curl@7", "pkg:npm/", "pkg:", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, purl string) {
		p, ok := PackageOfPurl(purl)
		if !ok {
			if p != (Package{}) {
				t.Fatalf("%q: not ok but returned %+v", purl, p)
			}
			return
		}
		if !slices.Contains(Ecosystems, p.Ecosystem) {
			t.Fatalf("%q: ecosystem %q has no client", purl, p.Ecosystem)
		}
		if p.Name == "" {
			t.Fatalf("%q: a package with no name", purl)
		}
	})
}

func FuzzOutdated(f *testing.F) {
	for _, e := range Ecosystems {
		f.Add(e, "1.2.3", "2.0.0")
		f.Add(e, "1.2.3", "1.2.3")
		f.Add(e, "v1.2.3", "v1.10.0")
	}
	f.Add("npm", "1.0.0-beta.1", "1.0.0")
	f.Add("pypi", "1.0rc1", "1.0")
	f.Add("maven", "1.0-SNAPSHOT", "1.0")
	f.Add("npm", "", "1.0.0")
	f.Fuzz(func(t *testing.T, eco, installed, latest string) {
		got := Outdated(eco, installed, latest)
		switch got {
		case "", "current", "major", "minor", "patch", "behind":
		default:
			t.Fatalf("Outdated(%q, %q, %q) = %q", eco, installed, latest, got)
		}
		// The same version is never reported as behind itself.
		if same := Outdated(eco, installed, installed); same != "" && same != "current" {
			t.Fatalf("Outdated(%q, %q, itself) = %q", eco, installed, same)
		}
		// Behind in one direction means not behind in the other.
		if got != "" && got != "current" {
			if back := Outdated(eco, latest, installed); back != "" && back != "current" {
				t.Fatalf("%q %q and %q are each behind the other (%q, %q)", eco, installed, latest, got, back)
			}
		}
	})
}
