package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/collector"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/store"
)

func digestOf(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// D238 on PostgreSQL: from a running image to its build, by a signed provenance or else by what an upload said, and from an application and a
// finding to where it runs.
func TestRunningImages_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	other := newTenant(t, ctx, h.sys, "elsewhere")
	application := func(tenant uuid.UUID, slug string) uuid.UUID {
		t.Helper()
		a := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: slug, Name: slug, BusinessCriticality: "medium", Lifecycle: "production"}
		if err := h.store.CreateApplication(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	finding := func(app uuid.UUID, kind domain.AssetType, key string) uuid.UUID {
		t.Helper()
		asset := &domain.Asset{ID: uuid.New(), TenantID: h.tenant, ApplicationID: &app, Type: kind, Key: key, DisplayName: key, Active: true}
		if err := h.store.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		f := &domain.Finding{ID: uuid.New(), TenantID: h.tenant, FindingKey: uuid.NewString(), DedupScope: "x", AssetID: asset.ID, ApplicationID: app, Track: "main", RuleScannerFamily: "tool", RuleID: "r", Title: "t",
			Category: domain.CategorySCA, Severity: domain.SeverityHigh, State: domain.StateOpen, FirstSeen: time.Now(), LastSeen: time.Now(), OccurrenceCount: 1, Version: 1}
		if err := h.store.UpsertFindings(ctx, h.tenant, []*domain.Finding{f}); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	checkout, billing := application(h.tenant, "checkout"), application(h.tenant, "billing")
	source := "runs-" + uuid.NewString()[:8]
	if err := h.sys.SaveClusterPolicy(ctx, domain.ClusterScanSourceKind, apply.PolicyObject{Name: source, Spec: []byte(`{"cluster":"e2e","runningImages":true}`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = h.sys.DeleteClusterPolicy(context.Background(), domain.ClusterScanSourceKind, source)
		_ = h.sys.DeleteClusterScanSourceStatus(context.Background(), source)
	})
	image := func(tenant uuid.UUID, workload, reference, digest, app string) *domain.RunningImage {
		return &domain.RunningImage{TenantID: tenant, Workload: domain.Workload{Cluster: "e2e", Namespace: "shop", APIVersion: "apps/v1", Kind: "Deployment", Name: workload}, Container: "main", Reference: reference, Digest: digest, Application: app, Pods: 2}
	}
	proven, declared, unknown := digestOf("a"), digestOf("b"), digestOf("c")
	all := []*domain.RunningImage{
		image(h.tenant, "api", "ghcr.io/acme/checkout:1.4", proven, ""),
		image(h.tenant, "cart", "ghcr.io/acme/cart:2", declared, "checkout"),
		image(h.tenant, "invoices", "ghcr.io/acme/Billing:7", unknown, "no-such-application"),
		image(h.tenant, "web", "nginx", "", ""),
		image(other, "api", "ghcr.io/acme/checkout:1.4", proven, ""),
	}
	if err := h.sys.SaveRunningImages(ctx, source, all); err != nil {
		t.Fatal(err)
	}
	for level, run := range map[int]string{1: "https://github.com/acme/checkout/actions/runs/1", 3: "https://github.com/acme/checkout/actions/runs/3"} {
		if _, _, err := h.store.SaveBuildProvenance(ctx, h.tenant, store.BuildProvenance{ApplicationID: checkout, BundleSHA256: strings.Repeat(fmt.Sprint(level), 64), ArtifactDigest: proven, Level: level, LevelReason: "r", BuildType: "t",
			Builder: "b", SourceRepository: "https://github.com/acme/checkout", SourceDigest: "9f2c1a8", SourceRef: "refs/heads/main", Invocation: run, IssuerOrg: "GitHub, Inc.", SignedAt: time.Now()}, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	ofImage := finding(billing, domain.AssetImage, "ghcr.io/acme/billing")
	ofRepo := finding(billing, domain.AssetRepository, "github.com/acme/checkout")
	ofCart := finding(billing, domain.AssetRepository, "https://github.com/acme/cart")
	ofWorkload := finding(billing, domain.AssetWorkload, "e2e/shop/Deployment/web")
	ofHost := finding(billing, domain.AssetHost, "ghcr.io/acme/billing")
	scans, err := h.store.EnsureScanSource(ctx, h.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	for i, commit := range []string{"0ld", "5be07c1", ""} { // the last upload names no commit, so it says nothing
		run := &domain.IngestRun{ID: uuid.New(), TenantID: h.tenant, ScannerFamily: "tool", Status: domain.RunCompleted, Track: "main", ApplicationID: billing, AssetID: h.finding(ofCart).AssetID, ScanSourceID: scans, CreatedAt: time.Now().Add(time.Duration(i) * time.Minute),
			Context: domain.UploadContext{Repository: "git@github.com:acme/cart.git", Branch: "main", Commit: commit, ImageRef: "ghcr.io/acme/cart:2", ImageDigest: declared}}
		if err := h.store.CreateIngestRun(ctx, run); err != nil {
			t.Fatal(err)
		}
	}

	viewer := h.tokenFor(auth.RoleViewer, "vera@acme.example")
	get := func(path string) query.RunningImagesResponse {
		t.Helper()
		code, b := h.callAs(viewer, "GET", path, nil, nil)
		var out query.RunningImagesResponse
		if code != http.StatusOK || json.Unmarshal(b, &out) != nil {
			t.Fatalf("%s: %d %s", path, code, b)
		}
		return out
	}
	names := func(r query.RunningImagesResponse) string {
		var out []string
		for _, i := range r.Items {
			out = append(out, i.Workload.Name)
		}
		return strings.Join(out, " ")
	}
	got := get("/api/v1/applications/" + checkout.String() + "/running")
	if names(got) != "api cart" || !got.Configured || got.More {
		t.Fatalf("checkout runs %s: %+v", names(got), got)
	}
	if b := got.Items[0].Build; b == nil || !b.Verified || b.Level != 3 || b.Commit != "9f2c1a8" || b.Ref != "refs/heads/main" || !strings.HasSuffix(b.Run, "/3") || b.Repository != "https://github.com/acme/checkout" {
		t.Errorf("the build with a provenance: %+v", b)
	}
	if b := got.Items[1].Build; b == nil || b.Verified || b.Level != 0 || b.Commit != "5be07c1" || b.Ref != "main" {
		t.Errorf("the build that an upload named: %+v", b)
	}
	if i := got.Items[0]; i.Source != source || i.Pods != 2 || i.Reference != "ghcr.io/acme/checkout:1.4" || i.SeenAt.IsZero() || i.FirstSeen.IsZero() {
		t.Errorf("the image: %+v", i)
	}
	if got := get("/api/v1/applications/" + billing.String() + "/running"); names(got) != "invoices" || got.Items[0].Build != nil {
		t.Errorf("billing runs %s: %+v", names(got), got.Items)
	}
	for what, c := range map[string]struct {
		id   uuid.UUID
		want string
	}{"an image": {ofImage, "invoices"}, "a repository": {ofRepo, "api"}, "a repository in another writing": {ofCart, "cart"}, "a workload": {ofWorkload, "web"}, "a host": {ofHost, ""}} {
		if got := names(get("/api/v1/findings/" + c.id.String() + "/running")); got != c.want {
			t.Errorf("a finding about %s runs in %q, not %q", what, got, c.want)
		}
	}

	// The next look: one is gone, and one has another version. What stays keeps when it was first seen.
	first := got.Items[0].FirstSeen
	second := source + "-2"
	t.Cleanup(func() { _ = h.sys.DeleteClusterScanSourceStatus(context.Background(), second) })
	if err := h.sys.SaveRunningImages(ctx, second, []*domain.RunningImage{all[3]}); err != nil {
		t.Fatal(err)
	}
	if err := h.sys.SaveRunningImages(ctx, source, []*domain.RunningImage{all[0], image(h.tenant, "cart", "ghcr.io/acme/cart:3", digestOf("d"), "checkout")}); err != nil {
		t.Fatal(err)
	}
	got = get("/api/v1/applications/" + checkout.String() + "/running")
	if names(got) != "api cart" || !got.Items[0].FirstSeen.Equal(first) || !got.Items[0].SeenAt.After(first) || got.Items[1].Reference != "ghcr.io/acme/cart:3" || got.Items[1].Build != nil {
		t.Errorf("after the next look: %+v", got.Items)
	}
	if n := h.count(`SELECT count(*) FROM running_image WHERE source = $1`, source); n != 2 {
		t.Errorf("%d are kept of 2", n)
	}
	if n := h.count(`SELECT count(*) FROM running_image WHERE source = $1`, second); n != 1 {
		t.Errorf("the look of one source left %d of the 1 that another saw", n)
	}

	for path, want := range map[string]int{
		"/api/v1/applications/" + uuid.NewString() + "/running": 404, "/api/v1/findings/" + uuid.NewString() + "/running": 404, "/api/v1/findings/x/running": 404,
		"/api/v1/applications/" + application(other, "theirs").String() + "/running": 404,
	} {
		if code, _ := h.callAs(viewer, "GET", path, nil, nil); code != want {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := h.do("", "GET", "/api/v1/findings/"+ofImage.String()+"/running", nil, nil); code != http.StatusUnauthorized {
		t.Errorf("without signing in: %d", code)
	}
	// The source is deleted: nobody looks any more, so nothing is said to run.
	if err := h.sys.DeleteClusterScanSourceStatus(ctx, source); err != nil {
		t.Fatal(err)
	}
	if got := get("/api/v1/applications/" + checkout.String() + "/running"); len(got.Items) != 0 {
		t.Errorf("a deleted source left %+v", got.Items)
	}
}

// The whole way with the server's roles: the look at the pods, and a finding of the same workload.
func TestRunningImages_TheLook(t *testing.T) {
	ctx := context.Background()
	app, sys := setupStores(t, ctx)
	tenant := newTenant(t, ctx, sys, "pods")
	suffix := uuid.NewString()[:8]
	c := &scannedCluster{namespace: "team-" + suffix, application: "checkout", deployed: true}
	c.pods = []collector.Pod{{Object: collector.Object{Namespace: c.namespace, Name: "web-1-x", Owners: []collector.Owner{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", Controller: true}}},
		Containers: []collector.Container{{Name: "web", Image: "ghcr.io/acme/web:1", ImageID: "ghcr.io/acme/web@" + digestOf("e")}}}}
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO tenant_namespace (tenant_id, namespace) VALUES ($1, $2)`, tenant, c.namespace); err != nil {
		t.Fatal(err)
	}
	checkout := uuid.New()
	if err := app.CreateApplication(ctx, &domain.Application{ID: checkout, TenantID: tenant, Slug: "checkout", Name: "Checkout", BusinessCriticality: "medium", Lifecycle: "production"}); err != nil {
		t.Fatal(err)
	}
	source := "pods-" + suffix
	if err := sys.SaveClusterPolicy(ctx, domain.ClusterScanSourceKind, apply.PolicyObject{Name: source, Spec: []byte(`{"cluster":"e2e","runningImages":true}`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sys.DeleteClusterPolicy(context.Background(), domain.ClusterScanSourceKind, source) })
	col := &collector.Collector{Cluster: c, Store: sys, Log: slog.New(slog.NewTextHandler(t.Output(), nil)), Now: time.Now}
	col.Round(ctx, sys)
	got, err := app.RunningImagesOfApplication(ctx, tenant, checkout, 10)
	if err != nil || len(got) != 1 || got[0].Workload.Key() != "e2e/"+c.namespace+"/Deployment/web" || got[0].Digest != digestOf("e") {
		t.Fatalf("%+v %v", got, err)
	}
	if reads, err := app.ReadsRunningImages(ctx); err != nil || !reads {
		t.Errorf("a source reads the pods: %v %v", reads, err)
	}
	all, _ := sys.ListClusterScanSourceStatus(ctx)
	if i := slices.IndexFunc(all, func(st domain.ClusterScanSourceStatus) bool { return st.Name == source }); i < 0 || all[i].Running == nil || all[i].Running.Images != 1 {
		t.Errorf("the status: %+v", all)
	}
	if err := sys.DeleteClusterPolicy(ctx, domain.ClusterScanSourceKind, source); err != nil {
		t.Fatal(err)
	}
	col.Round(ctx, sys)
	if got, err := app.RunningImagesOfApplication(ctx, tenant, checkout, 10); err != nil || len(got) != 0 {
		t.Errorf("after the source: %+v %v", got, err)
	}
}
