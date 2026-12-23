package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
)

// `rampart apply` takes a ScheduledReport as the operator does, and names what is wrong in one it refuses (D241).
func TestApplyScheduledReport(t *testing.T) {
	ctx := context.Background()
	a := apply.NewApplier(apply.NewMemoryConfigStore())
	const head = "apiVersion: rampart.aspm.dev/v1alpha1\n"
	if _, err := a.ApplyDocument(ctx, []byte(head+"kind: Tenant\nmetadata:\n  name: acme\nspec:\n  namespaces: [acme-ns]\n")); err != nil {
		t.Fatal(err)
	}
	doc := func(ns, spec string) []byte {
		return []byte(head + "kind: ScheduledReport\nmetadata: {name: monthly, namespace: " + ns + "}\nspec: " + spec + "\n")
	}
	const good = `{schedule: "0 7 1 * *", connectors: [mail]}`
	if out, err := a.ApplyDocument(ctx, doc("acme-ns", good)); err != nil || !strings.Contains(out, "scheduledreport.rampart.aspm.dev/monthly configured") {
		t.Errorf("%q %v", out, err)
	}
	for want, d := range map[string][]byte{
		"TenantNotFound":       doc("nobody", good),
		"more than once a day": doc("acme-ns", `{schedule: "@hourly", connectors: [mail]}`),
		"spec.connectors":      doc("acme-ns", `{schedule: "@daily"}`),
		"recipients":           doc("acme-ns", `{schedule: "@daily", connectors: [mail], recipients: [a@b.c]}`),
	} {
		if _, err := a.ApplyDocument(ctx, d); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a refusal with %q, got %v", want, err)
		}
	}
}
