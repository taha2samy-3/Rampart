package operator_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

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

func TestTenantCannotClaimOwnNamespaceBeforeClaimingOthers(t *testing.T) {
	ctx := context.Background()
	st := apply.NewMemoryConfigStore()
	op := operator.NewOperator(st, operator.NewMockSecretProvider(), newMemorySecretStore(), nil)
	op.SetOwnNamespace("my-rampart")
	res, err := op.ReconcileTenant(ctx, &operator.TenantCR{
		Metadata: operator.Metadata{Name: "acme"},
		Spec:     operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"acme-ok", "my-rampart"}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cond := res.GetCondition("Ready")
	if cond == nil || cond.Status != "False" || cond.Reason != "ReservedNamespace" {
		t.Fatalf("expected ReservedNamespace for Rampart's own namespace, got %+v", cond)
	}
	for _, ns := range []string{"acme-ok", "my-rampart"} {
		if got, err := st.GetTenantByNamespace(ctx, ns); err != nil || got != nil {
			t.Errorf("namespace %q must not be claimed in store when validation fails, got tenant=%+v err=%v", ns, got, err)
		}
	}
}

func TestOperatorRBACLeastPrivilegeSecrets(t *testing.T) {
	type rbacRule struct {
		APIGroups []string `yaml:"apiGroups"`
		Resources []string `yaml:"resources"`
		Verbs     []string `yaml:"verbs"`
	}
	type rbacDoc struct {
		Kind  string     `yaml:"kind"`
		Rules []rbacRule `yaml:"rules"`
	}
	helmExprRe := regexp.MustCompile(`\{\{-?[^}]*\}\}`)
	loadHelmRBAC := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		inComment := false
		for _, line := range strings.Split(string(b), "\n") {
			trim := strings.TrimSpace(line)
			if inComment {
				if strings.Contains(trim, "*/}}") {
					inComment = false
				}
				continue
			}
			if strings.HasPrefix(trim, "{{- /*") || strings.HasPrefix(trim, "{{/*") {
				if !strings.Contains(trim, "*/}}") {
					inComment = true
				}
				continue
			}
			if strings.HasPrefix(trim, "{{") || strings.HasPrefix(trim, "#") {
				continue
			}
			if strings.Contains(line, "{{") {
				if strings.HasPrefix(trim, "resources:") && !strings.Contains(trim, "[") {
					line = helmExprRe.ReplaceAllString(line, "[tpl]")
				} else {
					line = helmExprRe.ReplaceAllString(line, "tpl")
				}
			}
			out = append(out, line)
		}
		return []byte(strings.Join(out, "\n"))
	}
	check := func(name string, data []byte) {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		found := 0
		for {
			var doc rbacDoc
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: failed to parse YAML: %v", name, err)
			}
			if doc.Kind != "ClusterRole" && doc.Kind != "Role" {
				continue
			}
			found++
			for _, rule := range doc.Rules {
				for _, res := range rule.Resources {
					if res == "secrets" && (len(rule.Verbs) != 1 || rule.Verbs[0] != "get") {
						t.Errorf("%s: secrets verbs must be [get] only, got %v", name, rule.Verbs)
					}
					if res == "roles" {
						t.Errorf("%s: unexpected roles permission with verbs %v", name, rule.Verbs)
					}
					if res == "rolebindings" {
						for _, v := range rule.Verbs {
							if v == "delete" {
								t.Errorf("%s: rolebindings must not grant delete verb (%v)", name, rule.Verbs)
							}
						}
					}
				}
			}
		}
		if found == 0 {
			t.Errorf("%s: no Role/ClusterRole documents parsed", name)
		}
	}

	staticRBAC, err := os.ReadFile("../../deploy/operator/rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	check("../../deploy/operator/rbac.yaml", staticRBAC)
	check("../../deploy/helm/rampart/templates/rbac.yaml", loadHelmRBAC("../../deploy/helm/rampart/templates/rbac.yaml"))
}
