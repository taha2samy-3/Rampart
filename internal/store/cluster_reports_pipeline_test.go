package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/collector"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

// scannedCluster is a cluster with one Deployment, and a report about its ReplicaSet as the Trivy Operator writes it.
type scannedCluster struct {
	namespace, application string
	deployed, reported     bool
	pods                   []collector.Pod
}

func (c *scannedCluster) Namespaces(context.Context) (map[string]map[string]string, string, error) {
	return map[string]map[string]string{"kube-system": nil, c.namespace: {"team": "shop"}}, "the-cluster", nil
}

func (c *scannedCluster) List(_ context.Context, r collector.Resource) ([]collector.Object, error) {
	if r.Name != "vulnerabilityreports" {
		return nil, collector.ErrNotServed
	}
	if !c.reported {
		return nil, nil
	}
	return []collector.Object{{Namespace: c.namespace, Name: "replicaset-web-1-web", UID: "r", Version: "1",
		Owners: []collector.Owner{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", Controller: true}}}}, nil
}

func (c *scannedCluster) Get(context.Context, collector.Resource, string, string) (map[string]any, error) {
	var o map[string]any
	return o, json.Unmarshal(fmt.Appendf(nil, `{"apiVersion":"aquasecurity.github.io/v1alpha1","kind":"VulnerabilityReport",
		"metadata":{"name":"replicaset-web-1-web","namespace":%q,"labels":{"trivy-operator.container.name":"web","trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"web-1"}},
		"report":{"artifact":{"repository":"library/nginx","tag":"1.16"},"scanner":{"name":"Trivy"},"vulnerabilities":[
			{"vulnerabilityID":"CVE-2019-20367","resource":"libbsd0","installedVersion":"0.9.1-2","fixedVersion":"0.9.1-2+deb10u1","severity":"CRITICAL"},
			{"vulnerabilityID":"CVE-2018-25009","resource":"libwebp6","installedVersion":"0.6.1-2","severity":"CRITICAL"}]}}`, c.namespace), &o)
}

func (c *scannedCluster) Pods(_ context.Context, each func(collector.Pod) error) error {
	for _, p := range c.pods {
		if err := each(p); err != nil {
			return err
		}
	}
	return nil
}

func (c *scannedCluster) Find(_ context.Context, w domain.Workload) (collector.Object, error) {
	switch {
	case !c.deployed:
		return collector.Object{}, collector.ErrGone
	case w.Kind == "ReplicaSet":
		return collector.Object{Namespace: c.namespace, Name: w.Name, Owners: []collector.Owner{{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", Controller: true}}}, nil
	}
	return collector.Object{Namespace: c.namespace, Name: w.Name, Labels: map[string]string{collector.ApplicationLabel: c.application}}, nil
}

// The whole way of a report of the cluster on PostgreSQL, with the roles of the server: the source as the operator keeps it, the look, the
// run, the findings, and the end of the workload.
func TestClusterReports_WholeWayOnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	tenant := newTenant(t, ctx, sys, "cluster")
	suffix := uuid.NewString()[:8]
	c := &scannedCluster{namespace: "team-" + suffix, application: "checkout", deployed: true, reported: true}
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO tenant_namespace (tenant_id, namespace) VALUES ($1, $2)`, tenant, c.namespace); err != nil {
		t.Fatal(err)
	}
	checkout := uuid.New()
	if err := app.CreateApplication(ctx, &domain.Application{ID: checkout, TenantID: tenant, Slug: "checkout", Name: "Checkout", BusinessCriticality: "medium", Lifecycle: "production"}); err != nil {
		t.Fatal(err)
	}
	source := "e2e-" + suffix
	spec := `{"cluster":"e2e","interval":"1m","reports":[{"group":"aquasecurity.github.io","version":"v1alpha1","resources":["vulnerabilityreports","configauditreports"],"parser":"trivyoperator"}]}`
	if err := sys.SaveClusterPolicy(ctx, domain.ClusterScanSourceKind, apply.PolicyObject{Name: source, Spec: []byte(spec)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sys.DeleteClusterPolicy(context.Background(), domain.ClusterScanSourceKind, source) })

	q := jobs.NewInMemJobQueue()
	gw := ingest.NewGatewayWithDeps(q, app, nil, nil)
	gw.SetObjectStore(objectstore.NewMemory())
	now := time.Now().UTC()
	col := &collector.Collector{Cluster: c, Ingest: gw.ClusterReports(), Store: sys, Log: slog.New(slog.NewTextHandler(t.Output(), nil)), Now: func() time.Time { return now }}
	look := func() domain.ClusterScanSourceStatus {
		t.Helper()
		now = now.Add(2 * time.Minute)
		col.Round(ctx, sys)
		for len(q.ParseJobs) > 0 {
			if err := gw.Processor().HandleParse(ctx, <-q.ParseJobs, 1); err != nil {
				t.Fatal(err)
			}
		}
		all, err := sys.ListClusterScanSourceStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range all {
			if st.Name == source {
				return st
			}
		}
		t.Fatal("the look left no status")
		return domain.ClusterScanSourceStatus{}
	}
	count := func(where string) (n int) {
		t.Helper()
		if err := sys.Pool().QueryRow(ctx, `SELECT count(*) FROM finding f JOIN asset a ON a.id = f.asset_id WHERE a.tenant_id = $1 AND a.type = 'workload' AND a.key = $2 AND `+where,
			tenant, "e2e/"+c.namespace+"/Deployment/web").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	st := look()
	if len(st.Resources) != 2 || st.Resources[0].Started != 1 || st.Resources[0].Reason != "" || st.Resources[1].Reason != "NotInCluster" {
		t.Fatalf("the first look: %+v", st)
	}
	if n := count(`f.state = 'open' AND f.track = 'vulnerabilityreports.aquasecurity.github.io'`); n != 2 {
		t.Fatalf("%d findings are open about the Deployment", n)
	}
	if n := count(fmt.Sprintf(`a.application_id = '%s'`, checkout)); n != 2 {
		t.Fatalf("%d findings are of the application that the label names", n)
	}
	if st = look(); st.Resources[0].Started != 0 {
		t.Fatalf("what did not change is read again: %+v", st)
	}
	c.reported = false
	look()
	if n := count(`f.state = 'open'`); n != 2 {
		t.Fatalf("a missing report left %d open", n)
	}
	c.deployed = false
	look()
	if n := count(`f.state = 'fixed' AND f.resolution = 'deleted_asset'`); n != 2 {
		t.Fatalf("%d findings ended with the workload", n)
	}
	if n := count(`a.active`); n != 0 {
		t.Fatal("the asset of a workload that is gone is active")
	}
	c.deployed, c.reported = true, true
	look()
	if n := count(`f.state = 'open' AND a.active`); n != 2 {
		t.Fatalf("%d findings are open again with the workload", n)
	}
}
