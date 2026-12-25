package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/operator"
	"rampart/internal/query"
	"rampart/internal/retention"
	"rampart/internal/store"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// D244: the periods of a tenant are its RetentionPolicy's, then the ClusterRetentionPolicy's, then the configuration's; and
// what cannot be read deletes nothing.
func TestRetentionPolicy_DecidesWhatTheSweepRemoves(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	setupRun := func(rule string) {
		run := h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult(rule, "a.go", 3)), domain.UploadContext{Repository: "github.com/acme/keep", Branch: "main"}))
		mustExec(t, h.pool, `UPDATE ingest_run_result SET created_at = $2 WHERE ingest_run_id = $1`, run.ID, time.Now().Add(-40*24*time.Hour))
	}
	setupRun("rule.a")
	left := func() int {
		return count(t, h.pool, `SELECT count(*) FROM ingest_run_result WHERE tenant_id = $1`, h.tenant)
	}
	put := func(name, spec, refused string) {
		t.Helper()
		if err := h.sys.SaveTenantPolicy(ctx, h.tenant, domain.RetentionPolicyKind, apply.PolicyObject{Namespace: "acme", Name: name, Spec: []byte(spec), Error: refused}); err != nil {
			t.Fatal(err)
		}
	}
	cluster := func(spec string) {
		t.Helper()
		if err := h.sys.SaveClusterPolicy(ctx, domain.RetentionPolicyKind, apply.PolicyObject{Name: "platform", Spec: []byte(spec)}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = h.sys.DeleteClusterPolicy(ctx, domain.RetentionPolicyKind, "platform") })
	sw := func() *retention.Sweeper {
		return retention.New(h.store, h.sys.ListTenantIDs, h.objects, nil, domain.DefaultRetentionPolicy(), quiet())
	}
	sweep := func() (retention.TenantResult, error) { return sw().SweepTenant(ctx, h.tenant) }

	// The configuration says 30 days and the results are 40 days old. The tenant asked for 60.
	put("default", `{"runResultsDays":60}`, "")
	if res, err := sweep(); err != nil || res.RunResults != 0 || left() == 0 {
		t.Fatalf("the longer period of the tenant: %+v %v", res, err)
	}
	// A later version that is refused does not put the 30 days back.
	put("default", `{"runResultsDays":-1}`, "negative")
	if res, err := sweep(); err != nil || res.RunResults != 0 {
		t.Fatalf("after a refused change: %+v %v", res, err)
	}
	// What is stored and cannot be read: nothing goes, and it is said.
	mustExec(t, h.pool, `UPDATE policy_object SET applied_spec = '{"later":1}' WHERE tenant_id = $1 AND kind = 'retention'`, h.tenant)
	if res, err := sweep(); err == nil || res != (retention.TenantResult{}) || left() == 0 {
		t.Fatalf("an unreadable policy: %+v %v", res, err)
	}
	// The platform's longer period holds for the tenant that says nothing, and the tenant's shorter one over it.
	if err := h.sys.DeleteTenantPolicy(ctx, h.tenant, domain.RetentionPolicyKind, "acme", "default"); err != nil {
		t.Fatal(err)
	}
	cluster(`{"runResultsDays":0}`)
	if res, err := sweep(); err != nil || res.RunResults != 0 || left() == 0 {
		t.Fatalf("the platform keeps for ever: %+v %v", res, err)
	}
	put("default", `{"runResultsDays":35}`, "")
	// Off is off, whatever a resource says.
	if res, err := sw().Off().SweepTenant(ctx, h.tenant); err != nil || res != (retention.TenantResult{}) || left() == 0 {
		t.Fatalf("retention off: %+v %v", res, err)
	}
	if res, err := sweep(); err != nil || res.RunResults == 0 || left() != 0 {
		t.Fatalf("the shorter period of the tenant: %+v %v", res, err)
	}
	// The audit log says whose word it was.
	var detail []byte
	if err := h.pool.QueryRow(ctx, `SELECT after FROM audit_event WHERE tenant_id = $1 AND action = 'retention.purge' ORDER BY at DESC LIMIT 1`, h.tenant).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Policy    domain.RetentionPolicy `json:"policy"`
		Resources []string               `json:"resources"`
	}
	if err := json.Unmarshal(detail, &d); err != nil || d.Policy.RunResultsDays != 35 || strings.Join(d.Resources, " ") != "cluster/platform acme/default" {
		t.Errorf("audit: %s %v", detail, err)
	}
	// Without its resources the tenant has the configuration again.
	if err := h.sys.DeleteClusterPolicy(ctx, domain.RetentionPolicyKind, "platform"); err != nil {
		t.Fatal(err)
	}
	if err := h.sys.DeleteTenantPolicy(ctx, h.tenant, domain.RetentionPolicyKind, "acme", "default"); err != nil {
		t.Fatal(err)
	}
	setupRun("rule.b")
	if res, err := sweep(); err != nil || res.RunResults == 0 {
		t.Fatalf("back to the configuration: %+v %v", res, err)
	}
}

// D244: the months of the timelines and of the audit log follow a ClusterRetentionPolicy, and none is dropped while one cannot be read.
func TestClusterRetentionPolicy_DecidesTheLogs(t *testing.T) {
	url := os.Getenv("RAMPART_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("RAMPART_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	h := newUploadHarness(t)
	owner, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	now := time.Now().UTC()
	old := now.AddDate(0, -20, 0) // past 400 days, inside seven years
	month := time.Date(old.Year(), old.Month(), 1, 0, 0, 0, 0, time.UTC)
	part := "audit_event_y" + month.Format("2006") + "_m" + month.Format("01")
	mustExec(t, owner, `CREATE TABLE IF NOT EXISTS `+part+` PARTITION OF audit_event FOR VALUES FROM ('`+month.Format("2006-01-02")+`') TO ('`+month.AddDate(0, 1, 0).Format("2006-01-02")+`')`)
	t.Cleanup(func() {
		mustExec(t, h.pool, `DELETE FROM cluster_policy WHERE kind = 'retention'`)
		_, _ = owner.Exec(ctx, `DROP TABLE IF EXISTS `+part)
	})
	there := func() bool { return count(t, owner, `SELECT count(*) FROM pg_class WHERE relname = $1`, part) == 1 }
	run := func(drop bool) error {
		return retention.MaintainLogs(ctx, owner, domain.DefaultRetentionPolicy(), drop, now, quiet())
	}
	if err := run(true); err != nil || !there() {
		t.Fatalf("seven years by the configuration: %v, there %v", err, there())
	}
	if err := h.sys.SaveClusterPolicy(ctx, domain.RetentionPolicyKind, apply.PolicyObject{Name: "default", Spec: []byte(`{"auditDays":400}`)}); err != nil {
		t.Fatal(err)
	}
	if err := run(false); err != nil || !there() {
		t.Fatalf("retention off: %v, there %v", err, there())
	}
	mustExec(t, h.pool, `UPDATE cluster_policy SET applied_spec = '{"later":1}' WHERE kind = 'retention'`)
	if err := run(true); err == nil || !strings.Contains(err.Error(), "no month was dropped") || !there() {
		t.Fatalf("an unreadable policy: %v, there %v", err, there())
	}
	mustExec(t, h.pool, `UPDATE cluster_policy SET applied_spec = '{"auditDays":400}' WHERE kind = 'retention'`)
	if err := run(true); err != nil || there() {
		t.Fatalf("400 days by the resource: %v, there %v", err, there())
	}
}

// D244: what the resources say in the cluster, with the real store: the in-memory one hid that a cluster policy could not be read back.
func TestRetentionAndHierarchyResources_SayTheirState(t *testing.T) {
	ctx := context.Background()
	e := newBindingEnv(t)
	t.Cleanup(func() { mustExec(t, e.h.pool, `DELETE FROM cluster_policy WHERE kind = 'retention'`) })
	op := operator.NewOperator(e.h.sys, nil, nil, nil)
	meta := func(name, ns string) operator.Metadata {
		return operator.Metadata{Name: name, Namespace: ns, Generation: 1}
	}
	policy := func(name, ns, says, want string) {
		t.Helper()
		cr, f := &operator.PolicyCR{Metadata: meta(name, ns), Spec: spec(t, says)}, op.ReconcileRetentionPolicy
		if ns == "" {
			f = op.ReconcileClusterRetentionPolicy
		}
		st, err := f(ctx, cr)
		if err != nil {
			t.Fatal(err)
		}
		if c := st.GetCondition("Ready"); c.Status+" "+c.Reason != want {
			t.Errorf("%s/%s: %+v, want %s", ns, name, c, want)
		}
	}
	policy("platform", "", `{"auditDays":400}`, "True Reconciled")
	policy("default", "", `{"auditDays":500}`, "True Reconciled")
	policy("platform", "", `{"auditDays":400}`, "False NotInForce")
	policy("default", e.ns, `{"rawReportsDays":30}`, "True Reconciled")
	policy("second", e.ns, `{"rawReportsDays":60}`, "False NotInForce")

	node := func(name, says, want, path string) {
		t.Helper()
		st, err := op.ReconcileHierarchyNode(ctx, &operator.HierarchyNodeCR{Metadata: meta(name, e.ns), Spec: spec(t, says)})
		if err != nil {
			t.Fatal(err)
		}
		if c := st.GetCondition("Ready"); c.Status+" "+c.Reason != want || st.Path != path {
			t.Errorf("node %s: %+v at %q, want %s at %q", name, c, st.Path, want, path)
		}
	}
	node("cards", `{"parent":"retail-banking"}`, "False ParentNotFound", "")
	node("retail-banking", `{"displayName":"Retail banking"}`, "True Reconciled", "retail_banking")
	node("cards", `{"parent":"retail-banking"}`, "True Reconciled", "retail_banking.cards")
	if _, done, err := op.FinalizeHierarchyNode(ctx, &operator.HierarchyNodeCR{Metadata: meta("cards", e.ns)}); err != nil || !done {
		t.Fatal(done, err)
	}
	if n := count(t, e.h.pool, `SELECT count(*) FROM hierarchy_node WHERE tenant_id = $1 AND path = 'retail_banking.cards' AND managed_by = 'none'`, e.h.tenant); n != 1 {
		t.Errorf("a node outlives its resource: %d", n)
	}
}

// D244: GET /api/v1/retention says every period and whose it is.
func TestRetentionAPI(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	api := query.NewAPIWithAuth(h.store, enrich.NewFeedStore(), auth.NewAuthenticatorWithStore(h.store))
	api.SetRetention(query.RetentionConfig{Enabled: true, Policy: domain.DefaultRetentionPolicy()})
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	h.server = httptest.NewServer(mux)
	t.Cleanup(h.server.Close)
	viewer := h.tokenFor(auth.RoleViewer, "viewer@acme.example")
	get := func() query.TenantRetention {
		t.Helper()
		code, body := h.callAs(viewer, "GET", "/api/v1/retention", nil, nil)
		var out query.TenantRetention
		if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("%d %s", code, body)
		}
		return out
	}
	period := func(r query.TenantRetention, name string) query.RetentionPeriod {
		for _, p := range r.Periods {
			if p.Name == name {
				return p
			}
		}
		t.Fatalf("no period %s in %+v", name, r.Periods)
		return query.RetentionPeriod{}
	}
	r := get()
	if !r.Enabled || r.Stopped != "" || len(r.Periods) != 9 || len(r.Resources) != 0 || period(r, "auditDays") != (query.RetentionPeriod{Name: "auditDays", Value: 2555, SetBy: "configuration"}) {
		t.Fatalf("no policy: %+v", r)
	}
	save := func(o apply.PolicyObject) {
		t.Helper()
		o.Namespace, o.Name = "acme", "ours"
		if err := h.sys.SaveTenantPolicy(ctx, h.tenant, domain.RetentionPolicyKind, o); err != nil {
			t.Fatal(err)
		}
	}
	save(apply.PolicyObject{Spec: []byte(`{"rawReportsDays":14}`)})
	save(apply.PolicyObject{Spec: []byte(`{"rawReportsDays":-14}`), Error: "retention.rawReportsDays must not be negative"})
	r = get()
	if period(r, "rawReportsDays") != (query.RetentionPeriod{Name: "rawReportsDays", Value: 14, SetBy: "tenant"}) || len(r.Problems) != 1 || r.Problems[0].Resource != "acme/ours" || r.Resources[0] != "acme/ours" {
		t.Errorf("a policy whose last change is refused: %+v", r)
	}
	mustExec(t, h.pool, `UPDATE policy_object SET applied_spec = '{"later":1}' WHERE tenant_id = $1 AND kind = 'retention'`, h.tenant)
	if r = get(); r.Stopped == "" || len(r.Periods) != 0 {
		t.Errorf("an unreadable policy: %+v", r)
	}
	if code, _ := h.callAs(h.tokenFor(auth.RoleIngest, "ci"), "GET", "/api/v1/retention", nil, nil); code != http.StatusForbidden {
		t.Errorf("a token that only uploads: %d", code)
	}
}

// D244: a HierarchyNode takes its place under its parent, does not move, and leaves what is under it.
func TestHierarchyNode_Resource(t *testing.T) {
	ctx := context.Background()
	h, other := newUploadHarness(t), newUploadHarness(t)
	save := func(h *uploadHarness, name, spec string) (domain.HierarchyState, error) {
		s, err := domain.ParseHierarchyNodeSpec(name, []byte(spec))
		if err != nil {
			t.Fatal(err)
		}
		return h.sys.SaveHierarchyNode(ctx, h.tenant, domain.HierarchyResource{Namespace: "acme", Name: name, Spec: *s})
	}
	app := func(slug, path string) uuid.UUID {
		id := domain.NewID()
		if err := h.store.SaveApplication(ctx, domain.Application{ID: id, TenantID: h.tenant, Slug: slug, Name: slug, HierarchyPath: path}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// The child is applied first: it waits.
	if _, err := save(h, "payments", `{"parent":"data-platform"}`); !errors.Is(err, domain.ErrHierarchyParent) {
		t.Fatalf("without its parent: %v", err)
	}
	// Applications made the path before anybody declared it. "datatplatform" is what LIKE would take for data_platform.
	app("cards", "data_platform.payments")
	app("root-app", "data_platform")
	app("stranger", "datatplatform.x")
	if st, err := save(h, "data-platform", `{"displayName":"Data platform","tags":["bu:data"]}`); err != nil || st.Path != "data_platform" || st.Applications != 2 {
		t.Fatalf("the root: %+v %v", st, err)
	}
	if st, err := save(h, "payments", `{"parent":"data-platform"}`); err != nil || st.Path != "data_platform.payments" || st.Applications != 1 {
		t.Fatalf("the child: %+v %v", st, err)
	}
	if n := h.count(`SELECT count(*) FROM hierarchy_node WHERE tenant_id = $1 AND path LIKE 'data\_%'`, h.tenant); n != 2 {
		t.Errorf("%d nodes: the ones that applications made are taken over, not doubled", n)
	}
	rolls, err := h.store.HierarchyRollups(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]domain.HierarchyRollup{}
	for _, r := range rolls {
		seen[r.Path] = r
	}
	if r := seen["data_platform"]; r.AppCount != 2 || r.ChildrenCount != 1 || r.Name != "Data platform" || r.Resource != "acme/data-platform" || len(r.Tags) != 1 {
		t.Errorf("roll-up of the root: %+v", r)
	}
	if r := seen["datatplatform"]; r.Resource != "" || r.AppCount != 1 {
		t.Errorf("a node nobody declares: %+v", r)
	}
	for name, c := range map[string]struct {
		name, spec string
		is         error
	}{
		"moved to the root": {"payments", `{}`, domain.ErrHierarchyMoved},
		"another slug":      {"payments", `{"parent":"data-platform","slug":"pay"}`, domain.ErrHierarchyMoved},
		"a path of another": {"twin", `{"parent":"data-platform","slug":"payments"}`, domain.ErrHierarchyTaken},
	} {
		if _, err := save(h, c.name, c.spec); !errors.Is(err, c.is) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The parent of another tenant is not there, and the same path is free.
	if _, err := save(other, "payments", `{"parent":"data-platform"}`); !errors.Is(err, domain.ErrHierarchyParent) {
		t.Errorf("the parent of another tenant: %v", err)
	}
	if _, err := save(other, "data-platform", `{}`); err != nil {
		t.Errorf("the same path in another tenant: %v", err)
	}
	// Deleted: the node and its applications stay, and another resource may declare it.
	if err := h.sys.OrphanHierarchyNode(ctx, h.tenant, "acme", "payments"); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT count(*) FROM hierarchy_node n JOIN application a ON a.hierarchy_node_id = n.id WHERE n.tenant_id = $1 AND n.path = 'data_platform.payments' AND n.managed_by = 'none'`, h.tenant); n != 1 {
		t.Errorf("after the delete: %d", n)
	}
	if st, err := save(h, "twin", `{"parent":"data-platform","slug":"payments"}`); err != nil || st.Applications != 1 {
		t.Errorf("declared again: %+v %v", st, err)
	}
	if n := other.count(`SELECT count(*) FROM hierarchy_node WHERE tenant_id = $1 AND managed_by = 'crd'`, other.tenant); n != 1 {
		t.Errorf("the other tenant lost its node")
	}
	var _ domain.HierarchyStore = (*store.PostgresStore)(nil)
}
