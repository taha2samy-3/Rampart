package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

const (
	vulns  = "vulnerabilityreports.reports.example.com"
	audits = "auditreports.reports.example.com"
)

// fakeCluster is a cluster in memory.
type fakeCluster struct {
	identity   string
	namespaces map[string]map[string]string
	reports    map[string][]Object // by resource
	objects    map[string]Object   // by the key of a workload without its cluster
	listErr    map[string]error
	findErr    map[string]error // by kind
	nsErr      error
	getErr     error
	gets       int
	finds      int
	extra      map[string]any // put into every report's metadata
	content    string
	pods       []Pod
	podErr     error
}

func (f *fakeCluster) Namespaces(context.Context) (map[string]map[string]string, string, error) {
	return f.namespaces, f.identity, f.nsErr
}

func (f *fakeCluster) List(_ context.Context, r Resource) ([]Object, error) {
	return slices.Clone(f.reports[r.String()]), f.listErr[r.String()]
}

func (f *fakeCluster) Get(_ context.Context, r Resource, namespace, name string) (map[string]any, error) {
	f.gets++
	if f.getErr != nil {
		return nil, f.getErr
	}
	for _, o := range f.reports[r.String()] {
		if o.Namespace == namespace && o.Name == name {
			meta := map[string]any{"name": name, "namespace": namespace, "uid": o.UID, "resourceVersion": o.Version, "generation": 3, "creationTimestamp": "2026-01-01T00:00:00Z",
				"managedFields": []any{"x"}, "annotations": map[string]any{SubjectAnnotation: "prod/other/Deployment/victim", "kubectl.kubernetes.io/last-applied-configuration": "{}", "keep": "me"}}
			maps.Copy(meta, f.extra)
			return map[string]any{"kind": "Report", "metadata": meta, "report": map[string]any{"found": name + f.content}}, nil
		}
	}
	return nil, ErrGone
}

func (f *fakeCluster) Pods(_ context.Context, each func(Pod) error) error {
	for _, p := range f.pods {
		if err := each(p); err != nil {
			return err
		}
	}
	return f.podErr
}

func (f *fakeCluster) Find(_ context.Context, w domain.Workload) (Object, error) {
	f.finds++
	if err := f.findErr[w.Kind]; err != nil {
		return Object{}, err
	}
	if o, ok := f.objects[w.Namespace+"/"+w.Kind+"/"+w.Name]; ok {
		return o, nil
	}
	if o, ok := f.objects["/"+w.Kind+"/"+w.Name]; ok {
		return o, nil
	}
	return Object{}, ErrGone
}

// fakeStore is the memory, and the pipeline.
type fakeStore struct {
	tenants  map[string]*domain.Tenant
	owners   map[string]string // namespace: tenant
	apps     map[string]bool   // tenant/slug
	states   map[string]domain.ClusterReportState
	started  []Report
	tenantOf []uuid.UUID
	gone     []string
	sources  int
	startErr error
	goneErr  error
	saveErr  error
	storeErr error
	running  map[string][]*domain.RunningImage
	runErr   error
}

func stateKey(st domain.ClusterReportState) string {
	return st.TenantID.String() + st.Source + st.Resource + st.Workload.Key()
}

func (f *fakeStore) SaveClusterScanSourceStatus(context.Context, domain.ClusterScanSourceStatus) error {
	return nil
}

func (f *fakeStore) ListClusterScanSourceStatus(context.Context) ([]domain.ClusterScanSourceStatus, error) {
	return nil, nil
}
func (f *fakeStore) DeleteClusterScanSourceStatus(context.Context, string) error { return nil }
func (f *fakeStore) ListClusterReportStates(_ context.Context, source, resource string) (out []domain.ClusterReportState, err error) {
	for _, st := range f.states {
		if st.Source == source && st.Resource == resource {
			out = append(out, st)
		}
	}
	return out, f.storeErr
}

func (f *fakeStore) SaveRunningImages(_ context.Context, source string, images []*domain.RunningImage) error {
	if f.runErr == nil {
		if f.running == nil {
			f.running = map[string][]*domain.RunningImage{}
		}
		f.running[source] = images
	}
	return f.runErr
}

func (f *fakeStore) SaveClusterReportState(_ context.Context, st domain.ClusterReportState) error {
	if f.saveErr == nil {
		f.states[stateKey(st)] = st
	}
	return f.saveErr
}

func (f *fakeStore) DeleteClusterReportState(_ context.Context, st domain.ClusterReportState) error {
	delete(f.states, stateKey(st))
	return nil
}

func (f *fakeStore) GetTenantByNamespace(_ context.Context, ns string) (*domain.Tenant, error) {
	return f.tenants[f.owners[ns]], nil
}

func (f *fakeStore) GetTenantBySlug(_ context.Context, slug string) (*domain.Tenant, error) {
	return f.tenants[slug], nil
}

func (f *fakeStore) LookupApplication(_ context.Context, t uuid.UUID, slug string) (*domain.Application, error) {
	for _, ten := range f.tenants {
		if ten.ID == t && f.apps[ten.Slug+"/"+slug] {
			return &domain.Application{Slug: slug}, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) SourceOf(_ context.Context, _ uuid.UUID, name string, _ *domain.IngestionPolicy) (uuid.UUID, error) {
	f.sources++
	if name != "cluster:tools" {
		return uuid.Nil, fmt.Errorf("the name of the source is %q", name)
	}
	return uuid.New(), nil
}

func (f *fakeStore) Start(_ context.Context, tenant uuid.UUID, r Report) (uuid.UUID, uuid.UUID, error) {
	if f.startErr != nil {
		return uuid.Nil, uuid.Nil, f.startErr
	}
	f.started, f.tenantOf = append(f.started, r), append(f.tenantOf, tenant)
	return uuid.New(), uuid.New(), nil
}

func (f *fakeStore) Gone(_ context.Context, _ uuid.UUID, st domain.ClusterReportState) (int, error) {
	if f.goneErr != nil {
		return 0, f.goneErr
	}
	f.gone = append(f.gone, st.Resource+" "+st.Workload.Key())
	return 1, nil
}

type fixture struct {
	t     *testing.T
	c     *fakeCluster
	s     *fakeStore
	spec  domain.ClusterScanSourceSpec
	now   time.Time
	last  *domain.ClusterScanSourceStatus
	names []string
}

// newFixture is a cluster where the shop team has a Deployment with reports of its ReplicaSet, as a scanner writes them.
func newFixture(t *testing.T) *fixture {
	shop, ops := &domain.Tenant{ID: uuid.New(), Slug: "shop"}, &domain.Tenant{ID: uuid.New(), Slug: "ops"}
	rs := []Owner{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", Controller: true}}
	return &fixture{t: t, now: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC),
		c: &fakeCluster{identity: "uid-1", namespaces: map[string]map[string]string{"shop": {}, "kube-system": {"team": "ops"}},
			reports: map[string][]Object{vulns: {
				{Namespace: "shop", Name: "web-1-nginx", UID: "a", Version: "1", Owners: rs},
				{Namespace: "shop", Name: "web-1-app", UID: "b", Version: "1", Owners: rs},
			}},
			objects: map[string]Object{
				"shop/ReplicaSet/web-1": {Namespace: "shop", Name: "web-1", Owners: []Owner{{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", Controller: true}}},
				"shop/Deployment/web":   {Namespace: "shop", Name: "web"},
			},
			listErr: map[string]error{}, findErr: map[string]error{}},
		s: &fakeStore{tenants: map[string]*domain.Tenant{"shop": shop, "ops": ops}, owners: map[string]string{"shop": "shop"}, apps: map[string]bool{}, states: map[string]domain.ClusterReportState{}},
		spec: domain.ClusterScanSourceSpec{Cluster: "prod", Reports: []domain.ClusterReportGroup{
			{Group: "reports.example.com", Version: "v1", Resources: []string{"vulnerabilityreports"}, Parser: "tool"}}},
	}
}

// look looks once, five minutes after the last time, and gives the workloads whose runs were started.
func (f *fixture) look() domain.ClusterScanSourceStatus {
	f.t.Helper()
	f.now = f.now.Add(5 * time.Minute)
	n := len(f.s.started)
	c := &Collector{Cluster: f.c, Ingest: f.s, Store: f.s, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return f.now }}
	st := c.Look(f.t.Context(), "tools", f.spec, f.last)
	f.last, f.names = &st, nil
	for _, r := range f.s.started[n:] {
		f.names = append(f.names, r.Workload.Key())
	}
	return st
}

func (f *fixture) wantStarted(what string, keys ...string) {
	f.t.Helper()
	if !slices.Equal(f.names, keys) {
		f.t.Fatalf("%s: runs of %v were started, not of %v", what, f.names, keys)
	}
}

func (f *fixture) wantGone(what string, keys ...string) {
	f.t.Helper()
	if !slices.Equal(f.s.gone, keys) {
		f.t.Fatalf("%s: closed %v, not %v", what, f.s.gone, keys)
	}
}

func TestLook_ReportsOfAWorkloadAreOneUpload(t *testing.T) {
	f := newFixture(t)
	st := f.look()
	f.wantStarted("the first look", "prod/shop/Deployment/web")
	r := f.s.started[0]
	if r.Parser != "tool" || r.Resource != vulns || f.s.tenantOf[0] != f.s.tenants["shop"].ID || r.SHA256 != hash(r.Body) {
		t.Fatalf("the upload is %+v", r)
	}
	var list struct {
		Kind  string
		Items []struct {
			Metadata map[string]any
			Report   map[string]string
		}
	}
	if err := json.Unmarshal(r.Body, &list); err != nil || list.Kind != "List" || len(list.Items) != 2 || list.Items[0].Report["found"] != "web-1-app" {
		t.Fatalf("the body is %s (%v)", r.Body, err)
	}
	for _, it := range list.Items {
		for _, k := range []string{"managedFields", "resourceVersion", "generation", "uid", "creationTimestamp"} {
			if _, ok := it.Metadata[k]; ok {
				t.Errorf("%s is in the upload, and changes without the report changing", k)
			}
		}
		a := it.Metadata["annotations"].(map[string]any)
		if a[SubjectAnnotation] != "prod/shop/Deployment/web" || a["keep"] != "me" || len(a) != 2 {
			t.Errorf("the annotations are %v: the subject is never the one the report states", a)
		}
	}
	got := st.Resources[0]
	if got.Reports != 2 || got.Workloads != 1 || got.Started != 1 || got.Reason != "" || st.Reason != "" || st.Identity != "uid-1" {
		t.Fatalf("the status is %+v", st)
	}
	gets := f.c.gets
	f.look()
	f.wantStarted("nothing changed")
	if f.c.gets != gets {
		t.Error("reports that did not change were read")
	}
}

func TestLook_ReadsOnlyWhatChanged(t *testing.T) {
	f := newFixture(t)
	f.look()
	f.c.reports[vulns][0].Version = "2"
	f.look()
	f.wantStarted("a new resource version with the same content")
	f.c.reports[vulns][0].Version, f.c.content = "3", " new"
	f.look()
	f.wantStarted("another content", "prod/shop/Deployment/web")
	// A rollout: the reports are of a new ReplicaSet, the workload is the same.
	f.c.objects["shop/ReplicaSet/web-2"] = f.c.objects["shop/ReplicaSet/web-1"]
	for i := range f.c.reports[vulns] {
		f.c.reports[vulns][i].Owners = []Owner{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-2", Controller: true}}
		f.c.reports[vulns][i].UID += "2"
		f.c.reports[vulns][i].Name = strings.Replace(f.c.reports[vulns][i].Name, "web-1", "web-2", 1)
	}
	f.look()
	f.wantStarted("a new version of the workload", "prod/shop/Deployment/web")
	f.spec.Reports[0].Parser = "other"
	f.look()
	f.wantStarted("another parser", "prod/shop/Deployment/web")
	if len(f.s.states) != 1 {
		t.Errorf("%d states are kept for one workload", len(f.s.states))
	}
	f.wantGone("no workload is gone")
}

func TestLook_FewerReportsAreNotBelievedAtOnce(t *testing.T) {
	f := newFixture(t)
	f.look()
	all := f.c.reports[vulns]
	f.c.reports[vulns] = all[:1]
	for range 12 { // 5 to 60 minutes: the first look only notes it
		f.look()
		f.wantStarted("a report expired and is written again soon")
	}
	f.c.reports[vulns] = all
	f.look()
	f.wantStarted("it is back, and the same")
	f.c.reports[vulns] = all[:1]
	f.look()
	f.wantStarted("the hour starts again")
	f.now = f.now.Add(time.Hour)
	f.look()
	f.wantStarted("an hour with one report", "prod/shop/Deployment/web")
}

func TestLook_AReportThatComesBackAfterAWhileStartsTheHourAgain(t *testing.T) {
	f := newFixture(t)
	f.look()
	all := f.c.reports[vulns]
	f.c.reports[vulns] = all[:1]
	f.look()
	f.c.reports[vulns] = all
	f.now = f.now.Add(2 * time.Hour)
	f.look()
	f.c.reports[vulns] = all[:1]
	f.look()
	f.wantStarted("fewer for the first time since all were there")
}

func TestLook_ClosesOnlyWhatIsGone(t *testing.T) {
	const web = vulns + " prod/shop/Deployment/web"
	gone := func(f *fixture) { f.c.reports[vulns] = nil; delete(f.c.objects, "shop/Deployment/web") }
	for name, tc := range map[string]struct {
		change func(*fixture)
		closed bool
		reason string
	}{
		"the workload is deleted":           {gone, true, ""},
		"the reports are, the workload not": {func(f *fixture) { f.c.reports[vulns] = nil }, false, ""},
		"the tool is removed":               {func(f *fixture) { gone(f); f.c.listErr[vulns] = ErrNotServed }, false, "NotInCluster"},
		"the reports may not be read":       {func(f *fixture) { gone(f); f.c.listErr[vulns] = ErrForbidden }, false, "Forbidden"},
		"the list fails":                    {func(f *fixture) { gone(f); f.c.listErr[vulns] = errors.New("timeout") }, false, "ReadFailed"},
		"the workload may not be read":      {func(f *fixture) { gone(f); f.c.findErr["Deployment"] = ErrForbidden }, false, ""},
		"the workload cannot be read now":   {func(f *fixture) { gone(f); f.c.findErr["Deployment"] = errors.New("timeout") }, false, "SomeFailed"},
		"the states cannot be read":         {func(f *fixture) { gone(f); f.s.storeErr = errors.New("down") }, false, "StoreError"},
		"a run of it is going":              {func(f *fixture) { gone(f); f.s.goneErr = ErrBusy }, false, ""},
		"another name for the cluster":      {func(f *fixture) { gone(f); f.spec.Cluster = "staging" }, false, ""},
		"the source is suspended":           {func(f *fixture) { gone(f); f.spec.Suspend = true }, false, "-"},
		"the namespace is of nobody now":    {func(f *fixture) { f.s.owners = nil }, false, ""},
		"the namespace is of another": {func(f *fixture) {
			f.s.owners["shop"] = "ops"
		}, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.look()
			tc.change(f)
			st := f.look()
			if tc.closed {
				f.wantGone(name, web)
			} else {
				f.wantGone(name)
				if len(f.s.states) == 0 {
					t.Error("what was read is forgotten, so it can never be closed")
				}
			}
			switch {
			case tc.reason == "-":
				if st.Reason != "Suspended" || len(st.Resources) != 0 {
					t.Errorf("the status is %+v", st)
				}
			case st.Resources[0].Reason != tc.reason:
				t.Errorf("the reason is %q, not %q", st.Resources[0].Reason, tc.reason)
			}
		})
	}
}

func TestLook_AWorkloadThatComesBackIsReadAgain(t *testing.T) {
	f := newFixture(t)
	f.look()
	reports, web := f.c.reports[vulns], f.c.objects["shop/Deployment/web"]
	f.c.reports[vulns] = nil
	delete(f.c.objects, "shop/Deployment/web")
	f.look()
	f.c.reports[vulns], f.c.objects["shop/Deployment/web"] = reports, web
	f.look()
	f.wantStarted("the same reports after the workload was gone", "prod/shop/Deployment/web")
}

func TestLook_AnotherClusterClosesNothing(t *testing.T) {
	f := newFixture(t)
	f.look()
	f.c.identity, f.c.reports[vulns], f.c.objects = "uid-2", nil, nil
	for range 2 {
		if st := f.look(); st.Reason != "AnotherCluster" || st.Identity != "uid-1" {
			t.Fatalf("the status is %+v", st)
		}
	}
	f.wantGone("the database moved to another cluster")
	f.spec.Cluster = "new"
	if st := f.look(); st.Reason != "" || st.Identity != "uid-2" {
		t.Fatalf("with a name of its own: %+v", st)
	}
	f.wantGone("what the old cluster reported stays")
}

func TestLook_ReportsMoveWithTheirName(t *testing.T) {
	f := newFixture(t)
	f.c.findErr["ReplicaSet"] = ErrForbidden
	st := f.look()
	f.wantStarted("the owner may not be read", "prod/shop/ReplicaSet/web-1")
	if !strings.Contains(st.Message, "ReplicaSet of apps/v1") {
		t.Errorf("the status does not say so: %q", st.Message)
	}
	f.c.findErr = map[string]error{}
	f.look()
	f.wantStarted("now it may", "prod/shop/Deployment/web")
	f.wantGone("they are under another name", vulns+" prod/shop/ReplicaSet/web-1")
}

func TestLook_WhoseReportItIs(t *testing.T) {
	report := func(ns string, owners ...Owner) Object {
		return Object{Namespace: ns, Name: "r", UID: "r", Version: "1", Owners: owners}
	}
	pod := Owner{APIVersion: "v1", Kind: "Pod", Name: "etcd"}
	for name, tc := range map[string]struct {
		report Object
		set    func(*fixture)
		want   []string
		tenant string
	}{
		"no owner: the namespace":                {report("shop"), nil, []string{"prod/Namespace/shop"}, "shop"},
		"no owner and no namespace: the cluster": {report(""), func(f *fixture) { f.spec.ClusterReportsTenant = "ops" }, []string{"prod/Cluster/prod"}, "ops"},
		"of the cluster, for nobody":             {report(""), nil, nil, ""},
		"a namespace of nobody":                  {report("kube-system"), nil, nil, ""},
		"a namespace by its label":               {report("kube-system"), func(f *fixture) { f.spec.Tenants = rule("ops", "ops") }, []string{"prod/Namespace/kube-system"}, "ops"},
		"a label of another value":               {report("kube-system"), func(f *fixture) { f.spec.Tenants = rule("ops", "dev") }, nil, ""},
		"a tenant that does not exist":           {report("kube-system"), func(f *fixture) { f.spec.Tenants = append(rule("nobody", "ops"), rule("ops", "ops")...) }, nil, ""},
		"the first rule that matches":            {report("kube-system"), func(f *fixture) { f.spec.Tenants = append(rule("shop", "ops"), rule("ops", "ops")...) }, []string{"prod/Namespace/kube-system"}, "shop"},
		"a rule does not take a namespace from its owner": {report("shop"), func(f *fixture) {
			f.c.namespaces["shop"] = map[string]string{"team": "ops"}
			f.spec.Tenants = rule("ops", "ops")
		}, []string{"prod/Namespace/shop"}, "shop"},
		"a static pod is not its node": {report("shop", pod), func(f *fixture) {
			f.c.objects["shop/Pod/etcd"] = Object{Namespace: "shop", Owners: []Owner{{APIVersion: "v1", Kind: "Node", Name: "n1", Controller: true}}}
		}, []string{"prod/shop/Pod/etcd"}, "shop"},
		"an owner of the cluster has no namespace": {report("shop", Owner{APIVersion: "example.com/v1", Kind: "Fleet", Name: "f"}), func(f *fixture) {
			f.c.objects["/Fleet/f"] = Object{Name: "f"}
		}, []string{"prod/Fleet/f"}, "shop"},
		"two owners and no controller: the namespace": {report("shop", pod, Owner{APIVersion: "v1", Kind: "Pod", Name: "b"}), nil, []string{"prod/Namespace/shop"}, "shop"},
		"the controller among two owners": {report("shop", pod, Owner{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", Controller: true}), nil,
			[]string{"prod/shop/Deployment/web"}, "shop"},
		"the owner is deleted already": {report("shop", pod), nil, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.c.reports[vulns] = []Object{tc.report}
			if tc.set != nil {
				tc.set(f)
			}
			st := f.look()
			f.wantStarted(name, tc.want...)
			if tc.tenant != "" && f.s.tenantOf[0] != f.s.tenants[tc.tenant].ID {
				t.Error("it went to another tenant")
			}
			if nobody := tc.tenant == "" && len(tc.report.Owners) == 0; nobody != (st.Resources[0].NoTenant == 1) {
				t.Errorf("the status is %+v", st.Resources[0])
			}
		})
	}
}

func rule(tenant, team string) []domain.ClusterReportTenant {
	return []domain.ClusterReportTenant{{Tenant: tenant, NamespaceSelector: domain.NamespaceSelector{MatchLabels: map[string]string{"team": team}}}}
}

func TestLook_OwnersThatGoRound(t *testing.T) {
	f := newFixture(t)
	f.c.objects["shop/Deployment/web"] = Object{Namespace: "shop", Owners: []Owner{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", Controller: true}}}
	if st := f.look(); st.Resources[0].Reason != "ReadFailed" || f.c.finds > 2 {
		t.Fatalf("%+v after %d questions", st.Resources[0], f.c.finds)
	}
}

func TestLook_Application(t *testing.T) {
	f := newFixture(t)
	f.c.namespaces["shop"] = map[string]string{ApplicationLabel: "Storefront"}
	st := f.look()
	if f.s.started[0].Application != "" || !strings.Contains(st.Message, `"storefront"`) {
		t.Fatalf("an application that is not there: %q, %q", f.s.started[0].Application, st.Message)
	}
	f.s.apps["ops/storefront"] = true
	f.look()
	f.wantStarted("another tenant has one of that name")
	f.s.apps["shop/storefront"] = true
	f.look()
	f.wantStarted("it is there now", "prod/shop/Deployment/web")
	if f.s.started[1].Application != "storefront" {
		t.Fatalf("the application is %q", f.s.started[1].Application)
	}
	f.s.apps["shop/web"] = true
	f.c.objects["shop/Deployment/web"] = Object{Namespace: "shop", Labels: map[string]string{ApplicationLabel: "web"}}
	f.look()
	f.wantStarted("the workload has a label of its own", "prod/shop/Deployment/web")
	if f.s.started[2].Application != "web" {
		t.Fatalf("the application is %q: the label of the workload comes first", f.s.started[2].Application)
	}
}

func TestLook_StartsAreBounded(t *testing.T) {
	f := newFixture(t)
	f.c.reports[vulns] = nil
	for i := range maxStarts + 30 {
		name := fmt.Sprintf("job-%03d", i)
		f.c.objects["shop/Job/"+name] = Object{Namespace: "shop", Name: name}
		f.c.reports[vulns] = append(f.c.reports[vulns], Object{Namespace: "shop", Name: name, UID: name, Version: "1", Owners: []Owner{{APIVersion: "batch/v1", Kind: "Job", Name: name}}})
	}
	if st := f.look(); st.Resources[0].Started != maxStarts || st.Resources[0].Waiting != 30 {
		t.Fatalf("the first look: %+v", st.Resources[0])
	}
	if f.c.gets != maxStarts {
		t.Errorf("%d reports were read for %d runs", f.c.gets, maxStarts)
	}
	if st := f.look(); st.Resources[0].Started != 30 || st.Resources[0].Waiting != 0 {
		t.Fatalf("the second look: %+v", st.Resources[0])
	}
	if f.s.sources != 2 {
		t.Errorf("the scan source was written %d times in two looks", f.s.sources)
	}
}

func TestLook_WhatCannotBeStartedIsTriedAgain(t *testing.T) {
	two := func(f *fixture) {
		f.c.reports[vulns] = append(f.c.reports[vulns], Object{Namespace: "shop", Name: "x", UID: "x", Version: "1"})
	}
	for name, tc := range map[string]struct {
		set     func(*fixture)
		reason  string
		waiting int
	}{
		"no such parser":                 {func(f *fixture) { f.s.startErr = &NotStarted{Reason: "UnknownParser", Message: "no", All: true} }, "UnknownParser", 0},
		"one is too large":               {func(f *fixture) { f.s.startErr = &NotStarted{Reason: "ReportTooLarge", Message: "no"} }, "ReportTooLarge", 2},
		"the start fails":                {func(f *fixture) { f.s.startErr = errors.New("down") }, "SomeFailed", 2},
		"the read fails":                 {func(f *fixture) { f.c.getErr = errors.New("down") }, "SomeFailed", 2},
		"it is deleted while it is read": {func(f *fixture) { f.c.getErr = ErrGone }, "", 2},
		"the state is not saved":         {func(f *fixture) { f.s.saveErr = errors.New("down") }, "SomeFailed", 2},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			two(f)
			tc.set(f)
			st := f.look()
			if got := st.Resources[0]; got.Reason != tc.reason || got.Waiting != tc.waiting || got.Started != 0 {
				t.Fatalf("the status is %+v", got)
			}
			f.s.startErr, f.c.getErr, f.s.saveErr = nil, nil, nil
			f.look()
			f.wantStarted("the next look", "prod/Namespace/shop", "prod/shop/Deployment/web")
		})
	}
}

func TestLook_ResourcesAreApart(t *testing.T) {
	f := newFixture(t)
	f.spec.Reports[0].Resources = []string{"auditreports", "vulnerabilityreports"}
	f.c.listErr[audits] = ErrNotServed
	st := f.look()
	f.wantStarted("one of the two is not in the cluster", "prod/shop/Deployment/web")
	if st.Resources[0].Reason != "NotInCluster" || st.Resources[1].Reason != "" {
		t.Fatalf("the status is %+v", st.Resources)
	}
	f.c.listErr = nil
	f.c.reports[audits] = f.c.reports[vulns]
	f.look()
	f.wantStarted("the other appears", "prod/shop/Deployment/web")
	f.c.reports[audits] = nil
	delete(f.c.objects, "shop/ReplicaSet/web-1")
	delete(f.c.objects, "shop/Deployment/web")
	f.look()
	f.wantGone("gone, while a report of the other kind is still there", audits+" prod/shop/Deployment/web", vulns+" prod/shop/Deployment/web")
}

func TestLook_NamespacesCannotBeRead(t *testing.T) {
	f := newFixture(t)
	f.look()
	f.c.nsErr, f.c.namespaces = ErrForbidden, nil
	st := f.look()
	if st.Reason != "Forbidden" || len(st.Resources) != 0 || st.Identity != "uid-1" {
		t.Fatalf("the status is %+v", st)
	}
	f.wantGone("nothing is known of the cluster")
}

func TestSpecHash(t *testing.T) {
	a := newFixture(t).spec
	same, b := a, a
	b.Interval = "10m"
	if SpecHash(a) == SpecHash(b) || SpecHash(a) != SpecHash(same) {
		t.Error("a changed spec has another hash, the same spec the same")
	}
}
