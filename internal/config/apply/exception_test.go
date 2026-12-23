package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
)

// `rampart apply` takes an Exception as the operator does, with a date written as YAML allows, and there is none for the cluster (D231).
func TestApplyException(t *testing.T) {
	ctx := context.Background()
	a := apply.NewApplier(apply.NewMemoryConfigStore())
	const head = "apiVersion: rampart.aspm.dev/v1alpha1\n"
	if _, err := a.ApplyDocument(ctx, []byte(head+"kind: Tenant\nmetadata:\n  name: acme\nspec:\n  namespaces: [acme-ns]\n")); err != nil {
		t.Fatal(err)
	}
	const spec = "spec:\n  condition: finding.kev\n  justification: why\n  owner: sara@acme.example\n  expiresAt: "
	for _, date := range []string{"2027-03-01T00:00:00Z", `"2027-03-01T00:00:00Z"`, "2027-03-01"} {
		out, err := a.ApplyDocument(ctx, []byte(head+"kind: Exception\nmetadata: {name: vpn, namespace: acme-ns}\n"+spec+date+"\n"))
		if err != nil || !strings.Contains(out, "exception.rampart.aspm.dev/vpn configured") {
			t.Errorf("%s: %q %v", date, out, err)
		}
	}
	for doc, want := range map[string]string{
		"kind: Exception\nmetadata: {name: bad, namespace: acme-ns}\nspec: {condition: finding.kev, justification: why, owner: sara@acme.example}\n": "has to end",
		"kind: Exception\nmetadata: {name: lost, namespace: nobody}\n" + spec + "2027-03-01\n":                                                       "TenantNotFound",
		"kind: ClusterException\nmetadata: {name: all}\n" + spec + "2027-03-01\n":                                                                    "",
	} {
		if _, err := a.ApplyDocument(ctx, []byte(head+doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a refusal with %q, got %v", want, err)
		}
	}
}
