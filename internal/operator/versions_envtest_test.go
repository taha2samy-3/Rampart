package operator_test

import (
	"context"
	"testing"

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"rampart/internal/operator"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// D245: an object is the same through either version, whichever it was written in, and the operator, which reads v1alpha1, sees both.
func TestV1beta1IsTheSameObject(t *testing.T) {
	c, store, _ := startEnv(t)
	ctx := context.Background()
	as := func(o *unstructured.Unstructured, version string) *unstructured.Unstructured {
		o = o.DeepCopy()
		o.SetGroupVersionKind(schema.GroupVersionKind{Group: operator.Group, Version: version, Kind: o.GetKind()})
		return o
	}
	read := func(o *unstructured.Unstructured, version string) map[string]any {
		t.Helper()
		got := as(o, version)
		if err := c.Get(ctx, client.ObjectKeyFromObject(o), got); err != nil {
			t.Fatalf("%s as %s: %v", o.GetKind(), version, err)
		}
		if got.GetAPIVersion() != operator.Group+"/"+version {
			t.Errorf("%s asked as %s came as %s", o.GetKind(), version, got.GetAPIVersion())
		}
		return got.Object
	}
	tenant := as(cr("Tenant", "", "acme", map[string]any{"displayName": "Acme", "namespaces": []any{"default"}}), "v1beta1")
	app := as(cr("Application", "default", "checkout", map[string]any{"displayName": "Checkout", "businessCriticality": "high"}), "v1beta1")
	old := cr("Application", "default", "billing", map[string]any{"displayName": "Billing"})
	for _, o := range []*unstructured.Unstructured{tenant, app, old} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatalf("%s %s: %v", o.GetKind(), o.GetName(), err)
		}
		ready(t, c, o, "Reconciled")
		alpha, beta := read(o, "v1alpha1"), read(o, "v1beta1")
		for _, part := range []string{"spec", "status"} {
			if !apiequality.Semantic.DeepEqual(alpha[part], beta[part]) {
				t.Errorf("%s %s: %s differs: %v and %v", o.GetKind(), o.GetName(), part, alpha[part], beta[part])
			}
		}
	}
	tn, err := store.GetTenantBySlug(ctx, "acme")
	if err != nil || tn == nil {
		t.Fatalf("the operator did not see the tenant: %v", err)
	}
	if a, err := store.GetApplicationBySlug(ctx, tn.ID, "checkout"); err != nil || a == nil || a.BusinessCriticality != "high" {
		t.Errorf("the operator did not see the application: %+v %v", a, err)
	}
	// The same rules in both: a value that v1alpha1 refuses is refused.
	bad := as(cr("Application", "default", "bad", map[string]any{"displayName": "Bad", "businessCriticality": "enormous"}), "v1beta1")
	if err := c.Create(ctx, bad); err == nil {
		t.Error("v1beta1 accepted a criticality that does not exist")
	}
	// A kind that is still changing has no v1beta1.
	if err := c.Create(ctx, as(cr("RetentionPolicy", "default", "x", map[string]any{"rawReportsDays": int64(3)}), "v1beta1")); err == nil {
		t.Error("RetentionPolicy was accepted as v1beta1")
	}
}
