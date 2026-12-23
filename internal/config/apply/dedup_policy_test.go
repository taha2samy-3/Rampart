package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
)

// `rampart apply` takes both kinds as the operator does, and names what is wrong in one it refuses (D237).
func TestApplyDedupPolicies(t *testing.T) {
	ctx := context.Background()
	a := apply.NewApplier(apply.NewMemoryConfigStore())
	const head = "apiVersion: rampart.aspm.dev/v1alpha1\n"
	if _, err := a.ApplyDocument(ctx, []byte(head+"kind: Tenant\nmetadata:\n  name: acme\nspec:\n  namespaces: [acme-ns]\n")); err != nil {
		t.Fatal(err)
	}
	const spec = "spec: {crossTool: {enabled: true, categories: [sca]}}\n"
	for doc, want := range map[string]string{
		"kind: DedupPolicy\nmetadata: {name: one, namespace: acme-ns}\n" + spec: "deduppolicy.rampart.aspm.dev/one configured",
		"kind: ClusterDedupPolicy\nmetadata: {name: all}\n" + spec:              "clusterdeduppolicy.rampart.aspm.dev/all configured",
	} {
		if out, err := a.ApplyDocument(ctx, []byte(head+doc)); err != nil || !strings.Contains(out, want) {
			t.Errorf("want %q, got %q %v", want, out, err)
		}
	}
	for doc, want := range map[string]string{
		"kind: DedupPolicy\nmetadata: {name: bad, namespace: acme-ns}\nspec: {scope: asset}\n":       "scope",
		"kind: ClusterDedupPolicy\nmetadata: {name: bad}\nspec: {crossTool: {categories: [dast]}}\n": "dast",
		"kind: DedupPolicy\nmetadata: {name: lost, namespace: nobody}\n" + spec:                      "TenantNotFound",
	} {
		if _, err := a.ApplyDocument(ctx, []byte(head+doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a refusal with %q, got %v", want, err)
		}
	}
}
