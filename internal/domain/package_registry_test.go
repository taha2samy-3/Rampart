package domain

import (
	"strconv"
	"strings"
	"testing"
)

func TestParsePackageRegistrySpec_Defaults(t *testing.T) {
	s, err := ParsePackageRegistrySpec([]byte(`{"ecosystem":"npm"}`))
	if err != nil {
		t.Fatalf("valid spec failed: %v", err)
	}
	if s.URL != "https://registry.npmjs.org" || s.CacheValidity != "24h" || s.RateLimitPerMinute != 60 {
		t.Fatalf("unexpected defaults: %+v", s)
	}
	if _, err := ParsePackageRegistrySpec([]byte(`{"ecosystem":"unknown"}`)); err == nil {
		t.Fatal("expected error for unknown ecosystem")
	}
	if _, err := ParsePackageRegistrySpec([]byte(`{"ecosystem":"pypi","url":"ftp://bad"}`)); err == nil {
		t.Fatal("expected error for non-http url")
	}

}

func TestPackageRegistrySpec_PrivateRegistries(t *testing.T) {
	ok := func(parse func([]byte) (PackageRegistrySpec, error), raw string) PackageRegistrySpec {
		t.Helper()
		s, err := parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return s
	}
	bad := func(parse func([]byte) (PackageRegistrySpec, error), raw, want string) {
		t.Helper()
		_, err := parse([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: want error containing %q, got %v", raw, want, err)
		}
	}

	s := ok(ParsePackageRegistrySpec, `{"ecosystem":"NPM","url":"https://npm.acme.internal/","internal":true,"packages":["@acme/*"," acme-core "],"resolutionOrder":1,"credentialsSecretRef":{"name":"npm-creds"}}`)
	if s.Ecosystem != "npm" || s.URL != "https://npm.acme.internal" || !s.HasCredentials() || s.Packages[1] != "acme-core" || s.ResolutionOrder != 1 {
		t.Fatalf("normalised spec: %+v", s)
	}
	if !s.IsEnabled() {
		t.Fatal("enabled by default")
	}

	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","url":"http://npm.acme.internal","credentialsSecretRef":{"name":"c"}}`, "only over https")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","url":"https://u:p@npm.acme.internal"}`, "must not carry a user")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","internal":true,"packages":["@acme/*"]}`, "needs its url")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","url":"https://n.acme","internal":true}`, "names the packages")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","packages":["@acme/*"]}`, "set internal: true")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","url":"https://n.acme","internal":true,"packages":["*"]}`, "bare *")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","url":"https://n.acme","internal":true,"packages":["@a*me/x"]}`, "only at the end")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","resolutionOrder":-1}`, "resolutionOrder")
	bad(ParsePackageRegistrySpec, `{"ecosystem":"composer"}`, "is not one of")

	many := make([]string, maxRegistryPackages+1)
	for i := range many {
		many[i] = `"p` + strconv.Itoa(i) + `"`
	}
	bad(ParsePackageRegistrySpec, `{"ecosystem":"npm","url":"https://n.acme","internal":true,"packages":[`+strings.Join(many, ",")+`]}`, "at most")

	// A cluster resource has no namespace to read a Secret from; apply cannot read Secrets at all.
	withSecret := `{"ecosystem":"maven","url":"https://repo.acme","credentialsSecretRef":{"name":"c"}}`
	bad(ParseClusterPackageRegistrySpec, withSecret, "ClusterPackageRegistry")
	bad(ParseAppliedPackageRegistrySpec, withSecret, "rampart apply")
	ok(ParseClusterPackageRegistrySpec, `{"ecosystem":"maven","url":"https://repo.acme","internal":true,"packages":["com.acme:*"]}`)
	ok(ParseAppliedPackageRegistrySpec, `{"ecosystem":"pypi"}`)
}
