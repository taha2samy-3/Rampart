package operator_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"rampart/internal/config/apply"
	"rampart/internal/operator"
)

func TestTenantCannotClaimReservedOrInvalidNamespaces(t *testing.T) {
	ctx := context.Background()
	op := operator.NewOperator(apply.NewMemoryConfigStore(), operator.NewMockSecretProvider(), newMemorySecretStore(), nil)
	for _, bad := range []string{"kube-system", "kube-public", "kube-node-lease", "rampart-system", "Bad_Name"} {
		st, err := op.ReconcileTenant(ctx, &operator.TenantCR{
			Metadata: operator.Metadata{Name: "acme"},
			Spec:     operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{bad}},
		})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", bad, err)
		}
		cond := st.GetCondition("Ready")
		if cond == nil || cond.Status != "False" || cond.Reason != "ReservedNamespace" {
			t.Errorf("namespace %q should be rejected with ReservedNamespace, got %+v", bad, cond)
		}
	}
}

func TestTenantIntegrationPackageRejectsLuaParser(t *testing.T) {
	ctx := context.Background()
	op := operator.NewOperator(apply.NewMemoryConfigStore(), operator.NewMockSecretProvider(), newMemorySecretStore(), nil)
	if _, err := op.ReconcileTenant(ctx, &operator.TenantCR{
		Metadata: operator.Metadata{Name: "acme"},
		Spec:     operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"acme-ns"}},
	}); err != nil {
		t.Fatal(err)
	}
	st, err := op.ReconcileIntegrationPackage(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "lua-parser", Namespace: "acme-ns", Generation: 1},
		Spec:     map[string]any{"kind": "parser", "runtime": "lua", "version": "1.0.0", "script": "return {}"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cond := st.GetCondition("Ready")
	if cond == nil || cond.Status != "False" || cond.Reason != "InvalidSpec" {
		t.Fatalf("expected InvalidSpec for tenant lua IntegrationPackage, got %+v", cond)
	}
}

func TestOperatorRBACLeastPrivilegeSecrets(t *testing.T) {
	for _, path := range []string{"../../deploy/helm/rampart/templates/rbac.yaml", "../../deploy/operator/rbac.yaml"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if strings.Contains(text, "verbs: [get, list, watch] #") || strings.Contains(text, "resources: [secrets]\n    verbs: [get, list, watch]") {
			t.Errorf("%s still grants list/watch on secrets", path)
		}
	}
}
