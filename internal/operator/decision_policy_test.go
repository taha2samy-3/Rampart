package operator_test

import (
	"context"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"rampart/internal/config/presets"
	"rampart/internal/operator"
)

// The API server takes both tables of CISA as they are shipped and the operator puts them in use; what the schema or the operator can
// see is wrong is refused (D239).
func TestDecisionTables_OnTheAPIServer(t *testing.T) {
	c, _, _ := startEnv(t)
	ctx := context.Background()
	for _, name := range []string{"cisa-bod-26-04", "cisa-ssvc"} {
		raw, err := presets.GetPreset("clusterslapolicy-" + name)
		if err != nil {
			t.Fatal(err)
		}
		var obj struct {
			Spec map[string]any `json:"spec"`
		}
		if err := yaml.Unmarshal(raw, &obj); err != nil {
			t.Fatal(err)
		}
		p := cr("ClusterSLAPolicy", "", name, obj.Spec)
		if err := c.Create(ctx, p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ready(t, c, p, "Reconciled")
	}
	table := func(row map[string]any) map[string]any {
		row["name"] = "act"
		return map[string]any{"decisions": map[string]any{"table": []any{row}}}
	}
	for name, row := range map[string]map[string]any{
		"days-and-none":  {"when": "true", "days": int64(3), "noDeadline": true},
		"no-days-at-all": {"when": "true", "days": int64(0)},
		"no-condition":   {"days": int64(3)},
	} {
		if err := c.Create(ctx, cr("ClusterSLAPolicy", "", name, table(row))); err == nil {
			t.Errorf("%s: the schema takes it", name)
		}
	}
	typo := cr("ClusterSLAPolicy", "", "typo", table(map[string]any{"when": "vuln.exposed"}))
	if err := c.Create(ctx, typo); err != nil {
		t.Fatal(err)
	}
	ready(t, c, typo, "InvalidSpec")
}

// The status of an SLA policy names the row of its decision table that is wrong (D239).
func TestSLAPolicies_DecisionTableIsChecked(t *testing.T) {
	ctx := context.Background()
	op, store, tn := analyzerFixture(t)
	for _, c := range []struct{ when, says string }{{"vuln.kev && app.internet_facing", ""}, {"vuln.exposed", "act"}} {
		spec := map[string]any{"decisions": map[string]any{"table": []any{map[string]any{"name": "act", "when": c.when, "days": 1}}}}
		own, err := op.ReconcileSLAPolicy(ctx, &operator.SLAPolicyCR{Metadata: operator.Metadata{Name: "default", Namespace: "acme-ns", Generation: 1}, Spec: spec})
		if err != nil {
			t.Fatal(err)
		}
		all, err := operator.NewClusterSLAPolicyReconciler(store).Reconcile(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "default", Generation: 1}, Spec: spec})
		if err != nil {
			t.Fatal(err)
		}
		for who, r := range map[string]*operator.Condition{"tenant": own.GetCondition("Ready"), "cluster": all.GetCondition("Ready")} {
			if r == nil || (r.Status == "True") != (c.says == "") || !strings.Contains(r.Message, c.says) {
				t.Errorf("%s, %s: %+v", who, c.when, r)
			}
		}
		if p, ok := store.SLAPolicy(tn.ID, "acme-ns", "default"); !ok || (p.Error == "") != (c.says == "") {
			t.Errorf("stored for %s: %+v %v", c.when, p, ok)
		}
	}
}
