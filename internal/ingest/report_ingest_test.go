package ingest_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

// fakeReportIngests is the system-role view the ReportIngest loop reads: the stored resources and the state rows.
type fakeReportIngests struct {
	tenant uuid.UUID
	objs   []domain.StoredPolicyObject
	state  map[string]domain.ReportIngestState
	saves  int
}

func (f *fakeReportIngests) ListTenantIDs(context.Context) ([]uuid.UUID, error) {
	return []uuid.UUID{f.tenant}, nil
}

func (f *fakeReportIngests) ListPoliciesByKind(_ context.Context, _ uuid.UUID, kind string) ([]domain.StoredPolicyObject, error) {
	if kind != domain.ReportIngestKind {
		return nil, nil
	}
	return f.objs, nil
}

func (f *fakeReportIngests) SaveReportIngestState(_ context.Context, _ uuid.UUID, st domain.ReportIngestState) error {
	f.saves++
	f.state[st.Namespace+"/"+st.Name] = st
	return nil
}

func (f *fakeReportIngests) GetReportIngestState(_ context.Context, _ uuid.UUID, ns, name string) (*domain.ReportIngestState, error) {
	if st, ok := f.state[ns+"/"+name]; ok {
		return &st, nil
	}
	return nil, nil
}

func (f *fakeReportIngests) DeleteReportIngestState(_ context.Context, _ uuid.UUID, ns, name string) error {
	delete(f.state, ns+"/"+name)
	return nil
}

func (f *fakeReportIngests) put(name string, spec map[string]any) {
	b, _ := json.Marshal(spec)
	for i, o := range f.objs {
		if o.Name == name {
			f.objs[i].Spec = b
			return
		}
	}
	f.objs = append(f.objs, domain.StoredPolicyObject{Origin: "tenant", Namespace: "team-a", Name: name, Spec: b, InForce: true})
}

// A3, D177: a ReportIngest becomes the run a presigned upload would: once per spec, through the same claim and parse
// job, with findings. What cannot start says why, and an object outside the tenant's prefix is never read.
func TestReportIngest_StartsOneRunPerSpec(t *testing.T) {
	ctx := context.Background()
	q := jobs.NewInMemJobQueue()
	gw := ingest.NewGateway(q)
	objects := objectstore.NewMemory()
	gw.SetObjectStore(objects)
	gw.SetRawBucket("rampart-raw")
	tenant := uuid.MustParse(ingest.DefaultTenantUUIDStr)
	sarif, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.ApplicationSpec{DisplayName: "shop", Type: "repo", Repository: shopRepo, Branch: "main"}
	app, err := spec.ToApplication(domain.NewID(), tenant, "shop")
	if err != nil {
		t.Fatal(err)
	}
	app.CreatedAt = time.Now().UTC()
	if err := gw.Store().CreateApplication(ctx, &app); err != nil {
		t.Fatal(err)
	}
	prefix := domain.ReportIngestObjectPrefix(tenant)
	src := &fakeReportIngests{tenant: tenant, state: map[string]domain.ReportIngestState{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	round := func() { ingest.ReportIngestRound(ctx, gw, src, log) }
	state := func(name string) domain.ReportIngestState { return src.state["team-a/"+name] }

	// The object is not there yet: no run, and the reason.
	src.put("nightly", map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": prefix + "reports/semgrep.sarif",
		"repository": shopRepo, "branch": "main", "commitSha": "abc123"})
	round()
	if st := state("nightly"); st.IngestRunID != nil || st.Reason != ingest.ReportIngestObjectNotFound {
		t.Fatalf("before the object exists: %+v", st)
	}

	objects.Put(prefix+"reports/semgrep.sarif", sarif)
	round()
	st := state("nightly")
	if st.IngestRunID == nil || st.Reason != "" {
		t.Fatalf("after the object exists: %+v", st)
	}
	run, err := gw.Store().GetIngestRun(ctx, tenant, *st.IngestRunID)
	if err != nil || run.ApplicationID != app.ID || run.Track != "main" || run.Context.Commit != "abc123" {
		t.Fatalf("the run: %+v err=%v", run, err)
	}
	select {
	case args := <-q.ParseJobs:
		if args.IngestRunID != run.ID {
			t.Fatalf("job for another run: %+v", args)
		}
		if err := gw.Processor().HandleParse(ctx, args, 1); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("no parse job was enqueued")
	}
	run, _ = gw.Store().GetIngestRun(ctx, tenant, run.ID)
	if run.Status != domain.RunCompleted || run.Stats.Created == 0 {
		t.Fatalf("the run did not complete with findings: %+v", run)
	}

	// The same spec again: nothing new. A changed spec: one new run.
	saves := src.saves
	round()
	round()
	if len(q.ParseJobs) != 0 || src.saves != saves {
		t.Fatalf("the same spec started again: jobs=%d saves=%d", len(q.ParseJobs), src.saves-saves)
	}
	src.put("nightly", map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": prefix + "reports/semgrep.sarif",
		"repository": shopRepo, "branch": "main", "commitSha": "def456"})
	round()
	if st2 := state("nightly"); st2.IngestRunID == nil || *st2.IngestRunID == run.ID || len(q.ParseJobs) != 1 {
		t.Fatalf("a changed spec makes one new run: %+v jobs=%d", st2, len(q.ParseJobs))
	}

	// Refusals, each with its reason; the other tenant's report is never read.
	other := "tenants/" + uuid.NewString() + "/reports/theirs.sarif"
	objects.Put(other, sarif)
	sum := sha256.Sum256([]byte("something else"))
	for name, c := range map[string]struct {
		spec   map[string]any
		reason string
	}{
		"other-tenant": {map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": other}, ingest.ReportIngestObjectOutsideTenant},
		"other-bucket": {map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": prefix + "reports/semgrep.sarif", "bucket": "someone-elses"}, ingest.ReportIngestObjectOutsideTenant},
		"bad-sha":      {map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": prefix + "reports/semgrep.sarif", "sha256": hex.EncodeToString(sum[:])}, ingest.ReportIngestSHA256Mismatch},
		"no-parser":    {map[string]any{"applicationSlug": "shop", "parser": "no-such-scanner", "objectKey": prefix + "reports/semgrep.sarif"}, ingest.ReportIngestUnknownParser},
		"no-app":       {map[string]any{"applicationSlug": "billing", "parser": "sarif", "objectKey": prefix + "reports/semgrep.sarif", "branch": "main"}, ingest.ReportIngestApplicationNotFound},
	} {
		src.put(name, c.spec)
		round()
		if st := state(name); st.IngestRunID != nil || st.Reason != c.reason || st.Message == "" {
			t.Errorf("%s: want reason %s, got %+v", name, c.reason, st)
		}
	}
	if n := len(q.ParseJobs); n != 1 {
		t.Fatalf("a refused resource enqueued a job: %d", n)
	}
	if strings.Contains(state("other-tenant").Message, "theirs") {
		t.Fatal("the message names the other tenant's object")
	}
}

// D233: a ReportIngest is held to the tenant's own limits, and counted like an upload over HTTP. Neither refusal is final:
// it starts once the quota allows it, with no change to the resource.
func TestReportIngest_TheTenantsQuotas(t *testing.T) {
	ctx := context.Background()
	q := jobs.NewInMemJobQueue()
	gw := ingest.NewGateway(q)
	objects := objectstore.NewMemory()
	gw.SetObjectStore(objects)
	gw.SetRawBucket("rampart-raw")
	tenant := uuid.New()
	sarif, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	quotas := func(perHour, bytes int64) {
		t.Helper()
		tn := domain.Tenant{ID: tenant, Slug: "team-a", DisplayName: "Team A"}
		if perHour > 0 {
			tn.Quotas.MaxIngestsPerHour = &perHour
		}
		if bytes > 0 {
			tn.Quotas.MaxReportBytes = &bytes
		}
		if err := gw.Store().CreateTenant(ctx, &tn); err != nil {
			t.Fatal(err)
		}
	}
	quotas(0, 0)
	spec := domain.ApplicationSpec{DisplayName: "shop", Type: "repo", Repository: shopRepo, Branch: "main"}
	app, err := spec.ToApplication(domain.NewID(), tenant, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Store().CreateApplication(ctx, &app); err != nil {
		t.Fatal(err)
	}
	key := domain.ReportIngestObjectPrefix(tenant) + "reports/semgrep.sarif"
	objects.Put(key, sarif)
	src := &fakeReportIngests{tenant: tenant, state: map[string]domain.ReportIngestState{}}
	round := func(name string) domain.ReportIngestState {
		if name != "" {
			src.put(name, map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": key, "repository": shopRepo, "branch": "main", "commitSha": name})
		}
		ingest.ReportIngestRound(ctx, gw, src, slog.New(slog.NewTextHandler(io.Discard, nil)))
		return src.state["team-a/"+name]
	}
	used := func() int64 {
		n, err := gw.Store().GetQuotaUsage(ctx, tenant, domain.UploadsQuotaKey, time.Now().UTC().Truncate(domain.UploadsQuotaWindow))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	quotas(0, int64(len(sarif))-1)
	if st := round("one"); st.IngestRunID != nil || st.Reason != ingest.ReportIngestOverQuota || !strings.Contains(st.Message, "maxReportBytes") || used() != 0 {
		t.Fatalf("over the tenant's size: %+v, %d counted", st, used())
	}
	quotas(1, int64(len(sarif)))
	round("")
	if st := src.state["team-a/one"]; st.IngestRunID == nil || used() != 1 {
		t.Fatalf("not started once the size was raised: %+v, %d counted", st, used())
	}
	for range 3 { // a refusal is not counted, or the hour would look busier with every round
		if st := round("two"); st.IngestRunID != nil || st.Reason != ingest.ReportIngestOverQuota || !strings.Contains(st.Message, "its 1 uploads of this hour") {
			t.Fatalf("over the hour: %+v", st)
		}
	}
	if used() != 1 || len(q.ParseJobs) != 1 {
		t.Fatalf("%d counted, %d jobs", used(), len(q.ParseJobs))
	}
	quotas(2, 0)
	round("")
	if st := src.state["team-a/two"]; st.IngestRunID == nil || used() != 2 {
		t.Fatalf("not started once the hour allows it: %+v, %d counted", st, used())
	}
	round("")
	if used() != 2 {
		t.Fatalf("a resource that has its run was counted again: %d", used())
	}

	gw.SetUploadsPerHour(2) // the platform's limit holds for these too
	quotas(100, 0)
	if st := round("three"); st.Reason != ingest.ReportIngestOverQuota {
		t.Fatalf("over the platform's limit: %+v", st)
	}
}
