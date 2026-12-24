package operator_test

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// D244: what the definitions themselves refuse, on a real API server, and that the operator watches the three kinds.
func TestRetentionAndHierarchyDefinitions(t *testing.T) {
	c, _, _ := startEnv(t)
	ctx := context.Background()
	if err := c.Create(ctx, cr("Tenant", "", "acme", map[string]any{"displayName": "Acme", "namespaces": []any{"default"}})); err != nil {
		t.Fatal(err)
	}
	n := func(v int64) any { return v }
	good := cr("RetentionPolicy", "default", "default", map[string]any{"rawReportsDays": n(30), "resolvedFindingsDays": n(0)})
	cluster := cr("ClusterRetentionPolicy", "", "default", map[string]any{"auditDays": n(365), "sboms": map[string]any{"maxAgeDays": n(0)}})
	node := cr("HierarchyNode", "default", "payments", map[string]any{"parent": "fintech"})
	for _, o := range []*unstructured.Unstructured{good, cluster, node} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatalf("%s: %v", o.GetKind(), err)
		}
	}
	ready(t, c, good, "Reconciled")
	ready(t, c, cluster, "Reconciled")
	ready(t, c, node, "Pending") // the store of this test keeps no hierarchy

	for name, o := range map[string]*unstructured.Unstructured{
		"at least 365 days":                 cr("ClusterRetentionPolicy", "", "a", map[string]any{"auditDays": n(364)}),
		"at least 180 days":                 cr("RetentionPolicy", "default", "a", map[string]any{"resolvedFindingsDays": n(1)}),
		"should have at least 1 properties": cr("RetentionPolicy", "default", "b", map[string]any{}),
		"greater than or equal to 0":        cr("RetentionPolicy", "default", "c", map[string]any{"rawReportsDays": n(-1)}),
		"spec.slug":                         cr("HierarchyNode", "default", "d", map[string]any{"slug": "a.b"}),
	} {
		if err := c.Create(ctx, o); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	change := func(spec map[string]any) error {
		cur := cr("HierarchyNode", "default", "payments", nil)
		if err := c.Get(ctx, client.ObjectKeyFromObject(node), cur); err != nil {
			t.Fatal(err)
		}
		cur.Object["spec"] = spec
		return c.Update(ctx, cur, client.DryRunAll)
	}
	for _, spec := range []map[string]any{{}, {"parent": "retail"}, {"parent": "fintech", "slug": "pay"}} {
		if err := change(spec); err == nil || !strings.Contains(err.Error(), "does not change") {
			t.Errorf("moved to %v: %v", spec, err)
		}
	}
	if err := change(map[string]any{"parent": "fintech", "displayName": "Payments", "tags": []any{"pci"}}); err != nil {
		t.Errorf("another name: %v", err)
	}
}
