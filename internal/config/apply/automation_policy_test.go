package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
)

// `rampart apply` takes both kinds as the operator does, and names what is wrong in one it refuses (D228).
func TestApplyAutomationPolicies(t *testing.T) {
	ctx := context.Background()
	a := apply.NewApplier(apply.NewMemoryConfigStore())
	const head = "apiVersion: rampart.aspm.dev/v1alpha1\n"
	if _, err := a.ApplyDocument(ctx, []byte(head+"kind: Tenant\nmetadata:\n  name: acme\nspec:\n  namespaces: [acme-ns]\n")); err != nil {
		t.Fatal(err)
	}
	const spec = "spec:\n  condition: finding.file.startsWith('test/')\n  actions:\n    setState: {state: out_of_scope, note: test code}\n"
	for doc, want := range map[string]string{
		"kind: AutomationPolicy\nmetadata: {name: tests, namespace: acme-ns}\n" + spec: "automationpolicy.rampart.aspm.dev/tests configured",
		"kind: ClusterAutomationPolicy\nmetadata: {name: all}\n" + spec:                "clusterautomationpolicy.rampart.aspm.dev/all configured",
	} {
		if out, err := a.ApplyDocument(ctx, []byte(head+doc)); err != nil || !strings.Contains(out, want) {
			t.Errorf("want %q, got %q %v", want, out, err)
		}
	}
	for doc, want := range map[string]string{
		"kind: AutomationPolicy\nmetadata: {name: bad, namespace: acme-ns}\nspec: {condition: finding.path == 'x', actions: {addTags: [a]}}\n": "path",
		"kind: ClusterAutomationPolicy\nmetadata: {name: bad}\nspec: {condition: 'true', actions: {setState: {state: fixed, note: n}}}\n":      "fixed",
		"kind: AutomationPolicy\nmetadata: {name: lost, namespace: nobody}\n" + spec:                                                           "TenantNotFound",
	} {
		if _, err := a.ApplyDocument(ctx, []byte(head+doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a refusal with %q, got %v", want, err)
		}
	}
}
