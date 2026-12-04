package domain

import (
	"fmt"
	"strings"
	"testing"
)

func TestComponentTypeKeepsOnlyCycloneDXTypes(t *testing.T) {
	for in, want := range map[string]string{
		"library": "library", "Operating-System": "operating-system", " container ": "container",
		"machine-learning-model": "machine-learning-model", "npm": "", "go-module": "", "SOURCE": "", "": "",
	} {
		if got := ComponentType(in); got != want {
			t.Errorf("ComponentType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanIdentity(t *testing.T) {
	if got := CleanCPE("cpe:/a:acme:lib:2"); got != "cpe:/a:acme:lib:2" {
		t.Errorf("a CPE 2.2 is kept, got %q", got)
	}
	if got := CleanCPE("acme lib"); got != "" {
		t.Errorf("what is not a CPE is dropped, got %q", got)
	}
	long := strings.Repeat("é", 600) // 1200 bytes
	if got := CleanIdentityText(long); len(got) > maxIdentityText || !strings.HasPrefix(long, got) {
		t.Errorf("a long value is cut on a rune boundary: %d bytes", len(got))
	}
	var refs []ExternalRef
	for i := 0; i < 60; i++ {
		refs = append(refs, ExternalRef{Type: "website", URL: fmt.Sprintf("https://example.com/%d", i)})
	}
	refs = append(refs, ExternalRef{Type: "x", URL: "file:///etc/passwd"}, ExternalRef{Type: "x", URL: "/relative"})
	if got := CleanExternalRefs(refs); len(got) != maxComponentRefs {
		t.Errorf("references = %d, want at most %d and only absolute safe urls", len(got), maxComponentRefs)
	}
	if got := CleanExternalRefs([]ExternalRef{{Type: "mailing-list", URL: "mailto:dev@acme.com"}}); len(got) != 1 {
		t.Errorf("a mailto reference is kept, got %v", got)
	}
}

func TestValidateInternalPackages(t *testing.T) {
	good := []string{"pkg:maven/com.acme/*", "pkg:npm/@acme/*", "pkg:npm/%40acme/*", "pkg:golang/github.com/acme/*", "pkg:pypi/acme-*", "pkg:npm/left-pad"}
	if err := ValidateInternalPackages(good); err != nil {
		t.Fatalf("valid patterns refused: %v", err)
	}
	for _, bad := range []string{
		"", " pkg:npm/x", "npm/@acme/*", "pkg:npm", "pkg:npm/", "pkg:*/acme", "pkg:NPM/acme", "pkg:npm/*", "pkg:npm/*/*",
		"pkg:npm/acme@1.0", "pkg:npm/acme?x=1", "pkg:npm/acme#sub", "pkg:npm/ac me", "pkg:npm/%zz", "pkg:" + strings.Repeat("a", 600) + "/x",
	} {
		if err := ValidateInternalPackages([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	many := make([]string, MaxInternalPackages+1)
	for i := range many {
		many[i] = fmt.Sprintf("pkg:npm/p%d", i)
	}
	if err := ValidateInternalPackages(many); err == nil {
		t.Error("more than the maximum number of patterns was accepted")
	}
}

func TestInternalMatcher(t *testing.T) {
	m := NewInternalMatcher([]string{"pkg:maven/com.acme/*", "pkg:npm/@acme/*", "pkg:golang/github.com/acme/*", "pkg:pypi/acme-*", "not a pattern"})
	for purl, want := range map[string]bool{
		"pkg:maven/com.acme/billing@1.2.3":              true,
		"pkg:maven/com.acme.evil/billing@1":             false, // a namespace that only starts the same is another namespace
		"pkg:npm/%40acme/ui@2.0.0":                      true,  // the scope encoded, as the purl spec writes it
		"pkg:npm/@acme/ui@2.0.0":                        true,  // and as some readers write it
		"pkg:npm/@acmeco/ui@1":                          false,
		"pkg:npm/lodash@4.17.21":                        false,
		"pkg:golang/github.com/acme/tools/cmd/x@v1.0.0": true, // * spans slashes
		"pkg:pypi/acme-auth@3":                          true,
		"pkg:pypi/acmeauth@3":                           false,
		"pkg:MAVEN/com.acme/billing@1":                  true, // the type is not case-sensitive
		"":                                              false,
		"lodash":                                        false,
	} {
		if got := m.Internal(SBOMComponent{Purl: purl}); got != want {
			t.Errorf("Internal(%q) = %v, want %v", purl, got, want)
		}
	}
	if !m.Internal(SBOMComponent{PurlBase: "pkg:maven/com.acme/billing"}) {
		t.Error("a component with only a purl_base is matched by it")
	}
	if (InternalMatcher{}).Internal(SBOMComponent{Purl: "pkg:maven/com.acme/billing@1"}) || !(InternalMatcher{}).Empty() {
		t.Error("the zero matcher matches nothing")
	}
}

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"a/*", "a/b", true}, {"a/*", "a/", true}, {"a/*", "ab", false}, {"a/*/c", "a/b/x/c", true}, {"a/*/c", "a/b/x", false},
		{"*b*", "abc", true}, {"a*a", "a", false}, {"a*a", "aa", true}, {"exact", "exact", true}, {"exact", "exactly", false},
	} {
		if got := globMatch(c.p, c.s); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}
