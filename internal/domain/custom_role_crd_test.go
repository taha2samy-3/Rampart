package domain_test

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"

	"rampart/internal/domain"
)

func crdSpecOf(t *testing.T, file string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/crds/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	v := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
	root := v["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)
	return root["properties"].(map[string]any)["spec"].(map[string]any)["properties"].(map[string]any)
}

func enumOf(v any) []string {
	out := []string{}
	for _, e := range v.(map[string]any)["enum"].([]any) {
		out = append(out, e.(string))
	}
	return out
}

// The CustomRole resource offers the permissions the server grants, no more and no fewer: one the resource leaves out cannot be
// given, and one the server does not know would be refused after Kubernetes accepted it.
func TestCustomRoleCRD_OffersWhatTheServerGrants(t *testing.T) {
	spec := crdSpecOf(t, "customrole.yaml")
	grantable := []string{}
	for _, p := range domain.PermissionCatalogue() {
		if p.Grantable {
			grantable = append(grantable, p.Name)
		}
	}
	if got := enumOf(spec["permissions"].(map[string]any)["items"]); !slices.Equal(got, grantable) {
		t.Errorf("the resource offers %v, the server grants %v", got, grantable)
	}
	for _, base := range enumOf(spec["extends"]) {
		if _, err := domain.ParseCustomRoleSpec([]byte(`{"extends":"` + base + `","permissions":["feeds.sync"]}`)); err != nil {
			t.Errorf("extends %s: %v", base, err)
		}
	}
	for _, p := range grantable {
		if _, err := domain.ParseCustomRoleSpec([]byte(`{"permissions":["` + p + `"]}`)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// The role of an AccessBinding is checked by Kubernetes as the server checks it.
func TestAccessBindingCRD_TakesTheRolesOfTheServer(t *testing.T) {
	role := crdSpecOf(t, "accessbinding.yaml")["role"].(map[string]any)
	re := regexp.MustCompile(role["pattern"].(string))
	for _, r := range append(slices.Clone(domain.BuiltinRoles), "custom:auditor", "custom:a.b-c", "custom:9", "custom:", "custom:-a", "custom:a-", "custom:A", "custom:a b", "platform-admin", "ingest", "", "owner ", "xadmin") {
		if ours := domain.ValidateBindingRole(r) == nil; ours != re.MatchString(r) {
			t.Errorf("%q: the server takes it %v, the resource %v", r, ours, !ours)
		}
	}
}
