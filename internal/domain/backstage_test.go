package domain_test

import (
	"errors"
	"strings"
	"testing"

	"rampart/internal/domain"
)

// D193: references as Backstage's references.md describes them: [<kind>:][<namespace>/]<name>, the context's
// defaults, compared in lower case.
func TestParseEntityRef(t *testing.T) {
	for _, tc := range []struct{ in, kind, ns, want string }{
		{"artist-relations-team", "group", "default", "group:default/artist-relations-team"},
		{"group:pet-managers", "group", "external-systems", "group:external-systems/pet-managers"},
		{"user:default/Jane.Doe", "group", "default", "user:default/jane.doe"},
		{"Internal/streetlights", "api", "external-systems", "api:internal/streetlights"},
		{"Group:Team_A", "group", "default", "group:default/team_a"},
		{" payments ", "group", "default", "group:default/payments"},
		{"CircleciBuildsDumpV2_avro_gcs", "component", "default", "component:default/circlecibuildsdumpv2_avro_gcs"},
	} {
		k, ns, n, err := domain.ParseEntityRef(tc.in, tc.kind, tc.ns)
		if got := k + ":" + ns + "/" + n; err != nil || got != tc.want {
			t.Errorf("%q: %q %v, want %q", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"", ":", "group:", "/name", "group:/x", "a b", "-lead", "trail-", "two--dashes", "na$me",
		"group:ns_with_underscore/x", strings.Repeat("a", 64), "ns/" + strings.Repeat("b", 64), "x/y/z"} {
		if _, _, _, err := domain.ParseEntityRef(in, "group", "default"); !errors.Is(err, domain.ErrCatalogInfo) {
			t.Errorf("%q accepted", in)
		}
	}
}

const catalogFile = `# the repository's catalog-info.yaml
apiVersion: backstage.io/v1alpha1
kind: Component
metadata:
  name: Shop-Web
  annotations:
    github.com/project-slug: acme/shop
spec:
  type: website
  lifecycle: production
  owner: payments
  system: checkout
---
apiVersion: backstage.io/v1alpha1
kind: API
metadata:
  name: shop-api
  namespace: Retail
spec:
  type: openapi
  lifecycle: production
  owner: user:default/jane
  definition: {$text: ./openapi.yaml}
---
apiVersion: backstage.io/v1alpha1
kind: Group
metadata: {name: payments}
spec: {type: team, children: []}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: not-backstage}
---
`

func TestParseCatalogInfo(t *testing.T) {
	es, err := domain.ParseCatalogInfo(catalogFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 {
		t.Fatalf("%d entities, want the Component and the API (the Group and the ConfigMap have no owner): %+v", len(es), es)
	}
	web, api := es[0], es[1]
	if web.Ref != "component:default/shop-web" || web.Kind != "Component" || web.Owner != "group:default/payments" ||
		web.System != "system:default/checkout" || web.Lifecycle != "production" || web.Type != "website" {
		t.Errorf("component: %+v", web)
	}
	// the API's namespace is its own, lower case; an owner with a namespace keeps it
	if api.Ref != "api:retail/shop-api" || api.Owner != "user:default/jane" || api.System != "" {
		t.Errorf("api: %+v", api)
	}
	// an owner without a namespace takes the entity's own namespace, as Backstage's table says
	es, err = domain.ParseCatalogInfo("apiVersion: backstage.io/v1alpha1\nkind: Resource\nmetadata: {name: db, namespace: data}\nspec: {owner: dba, type: database}\n")
	if err != nil || len(es) != 1 || es[0].Owner != "group:data/dba" || es[0].Ref != "resource:data/db" {
		t.Errorf("resource: %+v %v", es, err)
	}
	// a long or multi-line lifecycle is kept to one short line
	es, _ = domain.ParseCatalogInfo("apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata: {name: s}\nspec:\n  owner: t\n  lifecycle: |\n    production\n    and more\n")
	if len(es) != 1 || es[0].Lifecycle != "production" {
		t.Errorf("lifecycle: %+v", es)
	}
	// an empty file, or one with only other kinds, has no owned entity; that is not an error
	for _, in := range []string{"", "---\n", "apiVersion: backstage.io/v1alpha1\nkind: Template\nmetadata: {name: t}\nspec: {owner: x}\n"} {
		if es, err := domain.ParseCatalogInfo(in); err != nil || len(es) != 0 {
			t.Errorf("%q: %+v %v", in, es, err)
		}
	}
}

func TestParseCatalogInfoRefusals(t *testing.T) {
	head := "apiVersion: backstage.io/v1alpha1\nkind: Component\n"
	for name, in := range map[string]string{
		"no owner":           head + "metadata: {name: a}\nspec: {type: service}\n",
		"blank owner":        head + "metadata: {name: a}\nspec: {owner: '  '}\n",
		"owner is a system":  head + "metadata: {name: a}\nspec: {owner: 'system:core'}\n",
		"owner malformed":    head + "metadata: {name: a}\nspec: {owner: 'a b'}\n",
		"no name":            head + "metadata: {}\nspec: {owner: t}\n",
		"name with a colon":  head + "metadata: {name: 'a:b'}\nspec: {owner: t}\n",
		"name with a slash":  head + "metadata: {name: 'a/b'}\nspec: {owner: t}\n",
		"name too long":      head + "metadata: {name: " + strings.Repeat("n", 64) + "}\nspec: {owner: t}\n",
		"bad namespace":      head + "metadata: {name: a, namespace: 'x_y'}\nspec: {owner: t}\n",
		"system malformed":   head + "metadata: {name: a}\nspec: {owner: t, system: 'a b'}\n",
		"described twice":    head + "metadata: {name: a}\nspec: {owner: t}\n---\n" + head + "metadata: {name: A}\nspec: {owner: u}\n",
		"not YAML":           head + "metadata: [unclosed\n",
		"metadata is a list": head + "metadata: [a]\nspec: {owner: t}\n",
		"too large":          head + "metadata: {name: a}\nspec: {owner: t}\n#" + strings.Repeat("x", domain.MaxCatalogInfoBytes),
		"too many documents": strings.Repeat("---\napiVersion: v1\nkind: ConfigMap\n", 201),
	} {
		if _, err := domain.ParseCatalogInfo(in); !errors.Is(err, domain.ErrCatalogInfo) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// the error names the document, so the author can find it
	_, err := domain.ParseCatalogInfo("apiVersion: v1\nkind: ConfigMap\n---\n" + head + "metadata: {name: a}\nspec: {}\n")
	if err == nil || !strings.Contains(err.Error(), "document 2 (Component a): spec.owner is required") {
		t.Errorf("error: %v", err)
	}
}

func TestChooseCatalogEntity(t *testing.T) {
	comp := domain.CatalogEntity{Ref: "component:default/shop", Kind: "Component", Name: "shop", Owner: "group:default/a"}
	comp2 := domain.CatalogEntity{Ref: "component:default/shop-worker", Kind: "Component", Name: "shop-worker", Owner: "group:default/b"}
	api := domain.CatalogEntity{Ref: "api:default/shop-api", Kind: "API", Name: "shop-api", Owner: "group:default/c"}
	sys := domain.CatalogEntity{Ref: "system:default/checkout", Kind: "System", Name: "checkout", Owner: "group:default/d"}

	for name, tc := range map[string]struct {
		es         []domain.CatalogEntity
		want, slug string
		got        string
	}{
		"the only one":                  {[]domain.CatalogEntity{api}, "", "x", "api:default/shop-api"},
		"the only Component":            {[]domain.CatalogEntity{api, comp, sys}, "", "x", "component:default/shop"},
		"named by the slug":             {[]domain.CatalogEntity{comp, comp2}, "", "Shop-Worker", "component:default/shop-worker"},
		"named by the caller":           {[]domain.CatalogEntity{comp, comp2, api}, "shop-worker", "shop", "component:default/shop-worker"},
		"named with kind and namespace": {[]domain.CatalogEntity{comp, api}, "API:Default/Shop-API", "", "api:default/shop-api"},
	} {
		e, err := domain.ChooseCatalogEntity(tc.es, tc.want, tc.slug)
		if err != nil || e.Ref != tc.got {
			t.Errorf("%s: %q %v, want %q", name, e.Ref, err, tc.got)
		}
	}
	for name, tc := range map[string]struct {
		es         []domain.CatalogEntity
		want, slug string
		msg        string
	}{
		"nothing owned":       {nil, "", "shop", "no Component, API, Resource, System or Domain"},
		"two components":      {[]domain.CatalogEntity{comp, comp2}, "", "other", "describes component:default/shop, component:default/shop-worker"},
		"API and System only": {[]domain.CatalogEntity{api, sys}, "", "x", "name the one for this application"},
		"named but absent":    {[]domain.CatalogEntity{comp, api}, "billing", "", "component:default/billing is not in the file"},
		"named but malformed": {[]domain.CatalogEntity{comp}, "a b", "", "malformed"},
		"slug matches two":    {[]domain.CatalogEntity{{Ref: "api:a/shop-worker", Kind: "API", Name: "shop-worker", Owner: "x"}, {Ref: "api:b/shop-worker", Kind: "API", Name: "shop-worker", Owner: "y"}, sys}, "", "shop-worker", "name the one"},
	} {
		_, err := domain.ChooseCatalogEntity(tc.es, tc.want, tc.slug)
		if !errors.Is(err, domain.ErrCatalogInfo) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: %v, want %q", name, err, tc.msg)
		}
	}
}

// Untrusted input from CI: never panics, and every entity it returns is complete and well-formed.
func FuzzParseCatalogInfo(f *testing.F) {
	f.Add(catalogFile)
	f.Add("apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: a}\nspec: {owner: 'user:x/y'}\n")
	f.Add("---\n---\n")
	f.Add("apiVersion: backstage.io/v1\nkind: domain\nmetadata: {name: d, namespace: N}\nspec: {owner: g, system: s}\n")
	f.Fuzz(func(t *testing.T, in string) {
		es, err := domain.ParseCatalogInfo(in)
		if err != nil {
			if !errors.Is(err, domain.ErrCatalogInfo) {
				t.Fatalf("an error outside ErrCatalogInfo: %v", err)
			}
			return
		}
		for _, e := range es {
			for _, ref := range []string{e.Ref, e.Owner} {
				k, ns, n, err := domain.ParseEntityRef(ref, "x", "x")
				if err != nil || k+":"+ns+"/"+n != ref || ref != strings.ToLower(ref) {
					t.Fatalf("ref %q is not complete and lower case (%v)", ref, err)
				}
			}
			if !strings.HasPrefix(e.Owner, "group:") && !strings.HasPrefix(e.Owner, "user:") {
				t.Fatalf("owner %q is not a group or a user", e.Owner)
			}
			if strings.Contains(e.Lifecycle, "\n") || len(e.Lifecycle) > 64 || len(e.Type) > 64 {
				t.Fatalf("lifecycle or type not one short line: %q %q", e.Lifecycle, e.Type)
			}
		}
	})
}
