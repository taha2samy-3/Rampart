package ingest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/collector"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

type clusterFixture struct {
	t       *testing.T
	gw      *ingest.Gateway
	q       *jobs.InMemJobQueue
	objects *objectstore.Memory
	in      ingest.ClusterReports
	tenant  uuid.UUID
	source  uuid.UUID
	sarif   []byte
}

func newClusterFixture(t *testing.T, policy *domain.IngestionPolicy) *clusterFixture {
	q := jobs.NewInMemJobQueue()
	f := &clusterFixture{t: t, q: q, gw: ingest.NewGateway(q), objects: objectstore.NewMemory(), tenant: uuid.New()}
	f.gw.SetObjectStore(f.objects)
	f.in = f.gw.ClusterReports()
	var err error
	if f.sarif, err = os.ReadFile("../testdata/reports/sarif/semgrep.sarif"); err != nil {
		t.Fatal(err)
	}
	if f.source, err = f.in.SourceOf(t.Context(), f.tenant, "cluster:tools", policy); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *clusterFixture) report(name, resource string) collector.Report {
	sum := sha256.Sum256(f.sarif)
	return collector.Report{SourceID: f.source, Resource: resource, Parser: "sarif", Body: f.sarif, SHA256: hex.EncodeToString(sum[:]),
		Workload: domain.Workload{Cluster: "prod", Namespace: "shop", APIVersion: "apps/v1", Kind: "Deployment", Name: name}}
}

func (f *clusterFixture) start(r collector.Report) (run, asset uuid.UUID) {
	f.t.Helper()
	run, asset, err := f.in.Start(f.t.Context(), f.tenant, r)
	if err != nil {
		f.t.Fatal(err)
	}
	return run, asset
}

func (f *clusterFixture) parse() {
	f.t.Helper()
	for len(f.q.ParseJobs) > 0 {
		if err := f.gw.Processor().HandleParse(f.t.Context(), <-f.q.ParseJobs, 1); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *clusterFixture) open(asset uuid.UUID, track string) []*domain.Finding {
	f.t.Helper()
	got, err := f.gw.Store().GetActiveScopeFindings(f.t.Context(), f.tenant, asset, track)
	if err != nil {
		f.t.Fatal(err)
	}
	return slices.DeleteFunc(got, func(fd *domain.Finding) bool { return fd.State != domain.StateOpen }) // the store in memory gives them all
}

func (f *clusterFixture) gone(r collector.Report, run, asset uuid.UUID) (int, error) {
	return f.in.Gone(f.t.Context(), f.source, domain.ClusterReportState{TenantID: f.tenant, Resource: r.Resource, Workload: r.Workload, AssetID: asset, RunID: &run})
}

// D236: a report of a cluster is a run about the workload, on the track of its resource.
func TestClusterReports_StartARun(t *testing.T) {
	f := newClusterFixture(t, nil)
	r := f.report("web", "vulnerabilityreports.reports.example.com")
	runID, asset := f.start(r)
	run, err := f.gw.Store().GetIngestRun(t.Context(), f.tenant, runID)
	if err != nil || run.AssetID != asset || run.Track != r.Resource || run.ScanSourceID != f.source || run.Context.ClusterReport == nil || run.Context.ClusterReport.Workload != r.Workload {
		t.Fatalf("the run is %+v (%v)", run, err)
	}
	a, err := f.gw.Store().LookupAsset(t.Context(), f.tenant, domain.AssetWorkload, "prod/shop/Deployment/web")
	if err != nil || a.ID != asset || !a.Active {
		t.Fatalf("the asset is %+v (%v)", a, err)
	}
	f.parse()
	if run, _ = f.gw.Store().GetIngestRun(t.Context(), f.tenant, runID); run.Status != domain.RunCompleted || run.Stats.Created == 0 {
		t.Fatalf("the run did not complete with findings: %+v", run)
	}
	if again, _ := f.start(r); again == runID {
		t.Error("content that comes back is read again: a report between the two may have closed its findings")
	}
}

// What is gone closes its own findings alone: not another workload's, and not what another resource found on the same one.
func TestClusterReports_Gone(t *testing.T) {
	f := newClusterFixture(t, nil)
	const vulns, audits = "vulnerabilityreports.reports.example.com", "auditreports.reports.example.com"
	web, api, audit := f.report("web", vulns), f.report("api", vulns), f.report("web", audits)
	run, asset := f.start(web)
	if _, err := f.gone(web, run, asset); !errors.Is(err, collector.ErrBusy) {
		t.Fatalf("before its run has ended: %v", err)
	}
	_, other := f.start(api)
	f.start(audit)
	f.parse()
	n := len(f.open(asset, vulns))
	if n == 0 || len(f.open(other, vulns)) != n || len(f.open(asset, audits)) != n {
		t.Fatalf("%d findings to begin with, %d and %d", n, len(f.open(other, vulns)), len(f.open(asset, audits)))
	}
	before := f.open(asset, vulns)[0].ID
	closed, err := f.gone(web, run, asset)
	if err != nil || closed != n {
		t.Fatalf("closed %d of %d: %v", closed, n, err)
	}
	if len(f.open(asset, vulns)) != 0 || len(f.open(other, vulns)) != n || len(f.open(asset, audits)) != n {
		t.Fatalf("%d are open, and %d of the other workload, and %d of the other resource, of %d each", len(f.open(asset, vulns)), len(f.open(other, vulns)), len(f.open(asset, audits)), n)
	}
	fd, _, err := f.gw.Store().GetFinding(t.Context(), f.tenant, before)
	if err != nil || fd.State != domain.StateFixed || fd.Resolution == nil || *fd.Resolution != domain.ResolutionDeletedAsset || fd.ResolvedAt == nil || fd.Detection != domain.DetectionAbsent {
		t.Fatalf("the finding is %+v (%v): it is not a fix", fd, err)
	}
	if a, _ := f.gw.Store().LookupAsset(t.Context(), f.tenant, domain.AssetWorkload, web.Workload.Key()); a.Active {
		t.Error("the workload still counts in the inventory")
	}
	if again, err := f.gone(web, run, asset); err != nil || again != 0 {
		t.Fatalf("again: %d %v", again, err)
	}
	// It comes back: the findings are open again, and the workload is there.
	f.start(web)
	f.parse()
	if got := f.open(asset, vulns); len(got) != n {
		t.Fatalf("%d of %d findings are open again", len(got), n)
	}
	if a, _ := f.gw.Store().LookupAsset(t.Context(), f.tenant, domain.AssetWorkload, web.Workload.Key()); !a.Active {
		t.Error("the workload that came back does not count")
	}
}

func TestClusterReports_GoneKeepsWhatTheSourceKeeps(t *testing.T) {
	no := false
	f := newClusterFixture(t, &domain.IngestionPolicy{CloseOldFindings: &no})
	r := f.report("web", "vulnerabilityreports.reports.example.com")
	run, asset := f.start(r)
	f.parse()
	n := len(f.open(asset, r.Resource))
	if closed, err := f.gone(r, run, asset); err != nil || closed != 0 || len(f.open(asset, r.Resource)) != n {
		t.Fatalf("closed %d of %d although the source closes nothing: %v", closed, n, err)
	}
}

func TestClusterReports_NotStarted(t *testing.T) {
	small := int64(10)
	for name, tc := range map[string]struct {
		policy *domain.IngestionPolicy
		change func(*clusterFixture, *collector.Report)
		reason string
		all    bool
	}{
		"no such parser":                 {nil, func(_ *clusterFixture, r *collector.Report) { r.Parser = "no-such-tool" }, ingest.ReportIngestUnknownParser, true},
		"no object storage":              {nil, func(f *clusterFixture, _ *collector.Report) { f.gw.SetObjectStore(nil) }, ingest.ReportIngestNoObjectStorage, true},
		"a parser not accepted":          {&domain.IngestionPolicy{AcceptedFormats: []string{"gitleaks"}}, nil, ingest.ReportIngestFormatNotAccepted, true},
		"larger than the source accepts": {&domain.IngestionPolicy{MaxReportBytes: &small}, nil, ingest.ReportIngestTooLarge, false},
		"larger than the tenant accepts": {nil, func(f *clusterFixture, _ *collector.Report) {
			if err := f.gw.Store().CreateTenant(f.t.Context(), &domain.Tenant{ID: f.tenant, Slug: "a", Quotas: domain.TenantQuotas{MaxReportBytes: &small}}); err != nil {
				f.t.Fatal(err)
			}
		}, ingest.ReportIngestTooLarge, false},
		"no such application": {nil, func(_ *clusterFixture, r *collector.Report) { r.Application = "gone" }, ingest.ReportIngestApplicationNotFound, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClusterFixture(t, tc.policy)
			r := f.report("web", "vulnerabilityreports.reports.example.com")
			if tc.change != nil {
				tc.change(f, &r)
			}
			_, _, err := f.in.Start(t.Context(), f.tenant, r)
			var no *collector.NotStarted
			if !errors.As(err, &no) || no.Reason != tc.reason || no.All != tc.all || no.Message == "" {
				t.Fatalf("the answer is %v", err)
			}
			if len(f.q.ParseJobs) != 0 {
				t.Error("a job was made")
			}
			if n := f.objects.Len(); n != 0 {
				t.Errorf("%d objects are left in the storage", n)
			}
		})
	}
}

// Only the server says that a report is of a cluster: a client that could would close the findings of a workload with an empty one.
func TestClusterReport_IsNotForClients(t *testing.T) {
	c := domain.UploadContext{ClusterReport: &domain.ClusterReportRef{Resource: "x"}}
	if err := c.CheckHostname(); err == nil || !strings.Contains(err.Error(), "cluster_report") {
		t.Fatalf("a client may say it: %v", err)
	}
	if got := ingest.DetermineAssetType(domain.CategorySCA, domain.UploadContext{ImageRef: "nginx", ClusterReport: c.ClusterReport}); got != domain.AssetWorkload {
		t.Errorf("the asset is a %s", got)
	}
	if got := ingest.ResolveTrack(domain.UploadContext{Environment: "prod", ClusterReport: c.ClusterReport}); got != "x" {
		t.Errorf("the track is %q", got)
	}
}

// The parser of a tool that names itself alike in all its reports, end to end: what one kind of report says ends nothing of the other's, and a
// new report of the kind closes what it does not say any more, and the subject is the one the server wrote.
func TestClusterReports_TwoKindsOfOneTool(t *testing.T) {
	f := newClusterFixture(t, nil)
	const vulns, configs = "vulnerabilityreports.aquasecurity.github.io", "configauditreports.aquasecurity.github.io"
	list := func(items string) []byte { return []byte(`{"apiVersion":"v1","kind":"List","items":[` + items + `]}`) }
	object := func(kind, report string) string {
		return `{"apiVersion":"aquasecurity.github.io/v1alpha1","kind":"` + kind + `","metadata":{"name":"r","namespace":"shop","labels":{"trivy-operator.container.name":"web"},` +
			`"annotations":{"rampart.aspm.dev/subject":"prod/shop/Deployment/web"}},"report":` + report + `}`
	}
	vuln := func(ids ...string) string {
		var v []string
		for _, id := range ids {
			v = append(v, `{"vulnerabilityID":"`+id+`","resource":"libbsd0","installedVersion":"0.9.1-2","severity":"CRITICAL"}`)
		}
		return object("VulnerabilityReport", `{"artifact":{"repository":"library/nginx","tag":"1.16"},"scanner":{"name":"Trivy"},"vulnerabilities":[`+strings.Join(v, ",")+`]}`)
	}
	send := func(resource, items string) uuid.UUID {
		t.Helper()
		r := f.report("web", resource)
		r.Parser, r.Body = "trivyoperator", list(items)
		sum := sha256.Sum256(r.Body)
		r.SHA256 = hex.EncodeToString(sum[:])
		run, asset := f.start(r)
		f.parse()
		got, err := f.gw.Store().GetIngestRun(t.Context(), f.tenant, run)
		if err != nil || got.Status != domain.RunCompleted {
			t.Fatalf("%s: %+v %v", resource, got, err)
		}
		return asset
	}
	asset := send(vulns, vuln("CVE-2019-20367", "CVE-2018-25009"))
	send(configs, object("ConfigAuditReport", `{"scanner":{"name":"Trivy"},"checks":[{"checkID":"KSV001","title":"Privilege escalation","severity":"MEDIUM","success":false,"messages":["set it to false"]}]}`))
	if v, c := len(f.open(asset, vulns)), len(f.open(asset, configs)); v != 2 || c != 1 {
		t.Fatalf("%d vulnerabilities and %d settings", v, c)
	}
	send(vulns, vuln("CVE-2018-25009"))
	if v, c := f.open(asset, vulns), len(f.open(asset, configs)); len(v) != 1 || c != 1 {
		t.Fatalf("one is fixed: %d vulnerabilities and %d settings are open", len(v), c)
	}
	send(vulns, vuln())
	if v, c := len(f.open(asset, vulns)), len(f.open(asset, configs)); v != 0 || c != 1 {
		t.Fatalf("a clean report: %d vulnerabilities and %d settings are open", v, c)
	}
}
