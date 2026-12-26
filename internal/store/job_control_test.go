package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"rampart/internal/auth"
	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/jobs"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

func (h *uploadHarness) jobs() domain.JobBoard {
	h.t.Helper()
	code, body := h.call("GET", "/api/v1/jobs", nil, nil)
	var b domain.JobBoard
	if code != http.StatusOK || json.Unmarshal(body, &b) != nil {
		h.t.Fatalf("%d %s", code, body)
	}
	return b
}

func (h *uploadHarness) retry(id int64) (int, string) {
	h.t.Helper()
	code, body := h.call("POST", fmt.Sprintf("/api/v1/jobs/%d/retry", id), nil, nil)
	return code, string(body)
}

// jobOf waits until the newest job of a kind has ended: a run says how it went a moment before its job does.
func (h *uploadHarness) jobOf(kind string) domain.BackgroundJob {
	h.t.Helper()
	for range 200 {
		b := h.jobs()
		if i := slices.IndexFunc(b.Recent, func(j domain.BackgroundJob) bool { return j.Kind == kind }); i >= 0 && len(b.Running) == 0 {
			return b.Recent[i]
		}
		time.Sleep(25 * time.Millisecond)
	}
	h.t.Fatalf("no %s ended: %+v", kind, h.jobs())
	return domain.BackgroundJob{}
}

// A report that the source refused is read once the source accepts it.
func TestRetryJob_Report_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	emptyQueue(t, ctx, h.sys)
	policy := func(formats ...string) {
		if _, err := h.sys.SaveScanSource(ctx, h.tenant, "strict", "", &domain.IngestionPolicy{AcceptedFormats: formats}); err != nil {
			t.Fatal(err)
		}
	}
	policy("trivy")
	uctx := domain.UploadContext{Repository: "github.com/acme/retry", Branch: "main"}
	run := h.send("strict", "", policyReport(t), uctx) // without a format: a declared one is refused at the door
	bad := h.jobOf(domain.JobReport)
	if run.Status != domain.RunFailed || bad.State != domain.JobFailed || !bad.CanRetry {
		t.Fatalf("run %+v, job %+v", run, bad)
	}

	viewer := h.tokenFor(auth.RoleMaintainer, "mia@acme.example")
	if code, body := h.do(viewer, "POST", fmt.Sprintf("/api/v1/jobs/%d/retry", bad.ID), nil, nil); code != http.StatusForbidden {
		t.Errorf("a maintainer: %d %s", code, body)
	}
	policy("sarif")
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes { // several people click at once
		wg.Go(func() { codes[i], _ = h.do(h.token, "POST", fmt.Sprintf("/api/v1/jobs/%d/retry", bad.ID), nil, nil) })
	}
	wg.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{202, 409, 409, 409}) {
		t.Errorf("one click counts: %v", codes)
	}
	again := h.waitRun(run.ID.String())
	if again.Status != domain.RunCompleted || again.Error != "" || again.Stats.Created == 0 {
		t.Errorf("the run after it: %+v", again)
	}
	done := h.jobOf(domain.JobReport)
	if done.ID != bad.ID || done.State != domain.JobDone || done.CanRetry {
		t.Errorf("the same job, done: %+v", done)
	}
	if code, body := h.retry(bad.ID); code != http.StatusConflict || !strings.Contains(body, "job-not-failed") {
		t.Errorf("a job that ended well: %d %s", code, body)
	}
	if n := h.count(`SELECT count(*) FROM ingest_run WHERE tenant_id = $1`, h.tenant); n != 1 {
		t.Errorf("%d runs", n)
	}
	emptyQueue(t, ctx, h.sys)
}

func TestRetryJob_Refusals_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	emptyQueue(t, ctx, h.sys)
	run := h.send("default", "sarif", []byte(`{"version":"2.1.0","runs":[{"tool":`), domain.UploadContext{Repository: "github.com/acme/refused", Branch: "main"})
	bad := h.jobOf(domain.JobReport)
	set := func(sql string) {
		if _, err := h.pool.Exec(ctx, `UPDATE ingest_run SET `+sql+` WHERE id = $1`, run.ID); err != nil {
			t.Fatal(err)
		}
	}
	for what, c := range map[string][2]string{
		"bytes that are not the declared ones": {`error = 'sha256_mismatch'`, `error = 'parse_error'`},
		"a size that is not":                   {`error = 'size_mismatch'`, `error = 'parse_error'`},
		"a report that was removed":            {`report_purged_at = now()`, `report_purged_at = NULL`},
		"a run that ended since":               {`status = 'completed'`, `status = 'failed'`},
	} {
		set(c[0])
		if code, body := h.retry(bad.ID); code != http.StatusConflict || !strings.Contains(body, "job-final") {
			t.Errorf("%s: %d %s", what, code, body)
		}
		if j := h.jobOf(domain.JobReport); j.CanRetry {
			t.Errorf("%s: the button is there", what)
		}
		set(c[1])
	}

	mine, theirs := map[string]any{"tenant_id": h.tenant.String(), "connector": "x"}, map[string]any{"tenant_id": uuid.NewString(), "connector": "x"}
	addJob(t, h.pool, "notify_delivery", "discarded", 8, theirs, true)
	addJob(t, h.pool, "notify_delivery", "running", 1, mine, false)
	addJob(t, h.pool, "notify_delivery", "available", 0, mine, false)
	addJob(t, h.pool, "notify_delivery", "retryable", 1, mine, false)
	addJob(t, h.pool, "advisory_refresh", "discarded", 8, mine, true)
	rows, _ := h.pool.Query(ctx, `SELECT id, CASE WHEN kind = 'advisory_refresh' OR args->>'tenant_id' <> $1::uuid::text THEN 404 ELSE 409 END FROM river.river_job WHERE queue = 'nobody-works-on-this'`, h.tenant)
	n := 0
	var id int64
	var want int
	if _, err := pgx.ForEachRow(rows, []any{&id, &want}, func() error {
		n++
		if code, body := h.retry(id); code != want {
			t.Errorf("job %d: %d, want %d: %s", id, code, want, body)
		}
		return nil
	}); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	for _, path := range []string{"0", "-3", "abc", "9999999999999999999999"} {
		if code, _ := h.call("POST", "/api/v1/jobs/"+path+"/retry", nil, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := h.retry(1 << 60); code != http.StatusNotFound {
		t.Errorf("no such job: %d", code)
	}

	// The queue does not take it: the run stays as it was.
	if _, err := h.store.RetryJob(ctx, h.tenant, bad.ID, func(context.Context, pgx.Tx, int64) error { return errors.New("no") }); err == nil {
		t.Error("no error")
	}
	if n := h.count(`SELECT count(*) FROM ingest_run WHERE tenant_id = $1 AND status = 'failed'`, h.tenant); n != 1 {
		t.Error("the run says it is queued, and no job reads it")
	}
	emptyQueue(t, ctx, h.sys)
}

// A failed notification says why in a word, and is sent when somebody asks again.
func TestRetryJob_Notification_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	emptyQueue(t, ctx, h.sys)
	var mu sync.Mutex
	fail := error(&jobs.PermanentError{Code: "x", Err: fmt.Errorf("posting to https://hooks.example/T0/s3cr3t: %w", connectors.StatusError(401))})
	w := river.NewWorkers()
	river.AddWorker(w, &jobs.NotifyDeliveryWorker{Reason: connectors.SendReason, Handle: func(context.Context, jobs.NotifyDeliveryArgs) error {
		mu.Lock()
		defer mu.Unlock()
		return fail
	}})
	river.AddWorker(w, &jobs.ParseWorker{})
	river.AddWorker(w, &jobs.AnalyzeSBOMWorker{})
	river.AddWorker(w, &jobs.AdvisoryRefreshWorker{})
	_ = h.queue.Stop(ctx) // its worker for notifications has no handler
	q, err := jobs.NewRiverQueue(ctx, h.store.Pool(), "", w)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Stop(ctx) }()
	h.api.SetJobRetry(q.RetryJobTx)
	if err := q.EnqueueDelivery(ctx, h.tenant, "on-call", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	bad := h.jobOf(domain.JobNotification)
	if bad.State != domain.JobFailed || bad.Reason != domain.SendCredentials || !bad.CanRetry || bad.Error != "" {
		t.Errorf("%+v", bad)
	}
	if _, body := h.call("GET", "/api/v1/jobs", nil, nil); strings.Contains(string(body), "s3cr3t") {
		t.Errorf("the answer holds the address: %s", body)
	}
	mu.Lock()
	fail = nil
	mu.Unlock()
	if code, body := h.retry(bad.ID); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, body)
	}
	for range 200 {
		if j := h.jobOf(domain.JobNotification); j.State == domain.JobDone {
			if j.Reason != "" || j.CanRetry {
				t.Errorf("sent: %+v", j)
			}
			emptyQueue(t, ctx, h.sys)
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("it was not sent")
}

// analyst is the analysis service as the API calls it.
type analyst struct {
	st     *store.PostgresStore
	queued []domain.AnalyzerRef
}

func (*analyst) DispatchAnalyzer(context.Context, uuid.UUID, domain.AnalyzerRef, domain.AnalysisTrigger) (int, error) {
	return 0, nil
}
func (*analyst) DispatchAsset(context.Context, uuid.UUID, uuid.UUID, domain.AnalysisTrigger) (int, error) {
	return 0, nil
}
func (a *analyst) Retry(ctx context.Context, tenant, sbom uuid.UUID, ref domain.AnalyzerRef) (bool, error) {
	ok, err := a.st.ClaimSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenant, SBOMID: sbom, Analyzer: ref, Trigger: domain.TriggerManual}, time.Hour)
	if ok {
		a.queued = append(a.queued, ref)
	}
	return ok, err
}

func TestRetryJob_Analysis_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	emptyQueue(t, ctx, h.sys)
	h.formatHint = ""
	h.waitRun(h.uploadAndComplete([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"left-pad","version":"1.0.0","purl":"pkg:npm/left-pad@1.0.0"}]}`),
		domain.UploadContext{Repository: "github.com/acme/sbom", Branch: "main"}))
	var sbom uuid.UUID
	if err := h.pool.QueryRow(ctx, `SELECT id FROM sbom WHERE tenant_id = $1`, h.tenant).Scan(&sbom); err != nil {
		t.Fatal(err)
	}
	ref := domain.AnalyzerRef{Kind: "external", Scope: "cluster", Name: "oss-index"}
	other := domain.AnalyzerRef{Kind: "external", Scope: "cluster", Name: "trivy"}
	for _, r := range []domain.AnalyzerRef{ref, other} {
		if _, err := h.store.ClaimSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: h.tenant, SBOMID: sbom, Analyzer: r, Trigger: domain.TriggerManual}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	addJob(t, h.pool, "analyze_sbom", "discarded", 5, map[string]any{"tenant_id": h.tenant.String(), "sbom_id": sbom.String(), "analyzer_kind": "external", "analyzer_scope": "cluster", "analyzer_name": "oss-index"}, true)
	j := h.jobOf(domain.JobAnalysis)
	if j.CanRetry {
		t.Error("the sweep queued it again, so there is nothing to ask for")
	}
	if code, body := h.retry(j.ID); code != http.StatusConflict {
		t.Errorf("one that is pending: %d %s", code, body)
	}
	if err := h.store.SaveSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: h.tenant, SBOMID: sbom, Analyzer: ref, State: domain.AnalysisFailed, Error: "quota"}); err != nil {
		t.Fatal(err)
	}
	if j = h.jobOf(domain.JobAnalysis); !j.CanRetry || j.Error != "quota" {
		t.Errorf("%+v", j)
	}
	if code, body := h.retry(j.ID); code != http.StatusConflict || !strings.Contains(body, "analysis-disabled") {
		t.Errorf("a server without analysis: %d %s", code, body)
	}
	svc := &analyst{st: h.store}
	h.api.SetAnalysisDispatcher(svc)
	if code, body := h.retry(j.ID); code != http.StatusTooManyRequests || !strings.Contains(body, "analysis-cooldown") {
		t.Errorf("asked for a moment ago: %d %s", code, body)
	}
	// Only the time of this analyzer counts.
	if _, err := h.pool.Exec(ctx, `UPDATE sbom_analysis SET last_manual_at = now() - interval '6 minutes' WHERE sbom_id = $1 AND analyzer_name = 'oss-index'`, sbom); err != nil {
		t.Fatal(err)
	}
	if code, body := h.retry(j.ID); code != http.StatusAccepted {
		t.Errorf("%d %s", code, body)
	}
	if len(svc.queued) != 1 || svc.queued[0] != ref {
		t.Errorf("queued %+v", svc.queued)
	}
	if code, _ := h.retry(j.ID); code != http.StatusConflict {
		t.Errorf("it is pending now: %d", code)
	}
	if n := h.count(`SELECT count(*) FROM river.river_job WHERE id = $1 AND state = 'discarded'`, j.ID); n != 1 {
		t.Error("the old job went back to the queue too")
	}
	emptyQueue(t, ctx, h.sys)
}

func TestRunTask_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	if err := schedule.Keep(ctx, h.pool, []string{}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = schedule.Keep(ctx, h.pool, []string{}) }()
	hourly := schedule.Task{ID: "test_asked", Lock: 0x7465_7374_0011, Every: time.Hour, Pool: h.pool}
	ran := 0
	f := func(context.Context) { ran++ }
	ask := func(token, id string) (int, string) {
		code, body := h.do(token, "POST", "/api/v1/schedule/"+id+"/run", nil, nil)
		return code, string(body)
	}
	task := func() *domain.ScheduledTask { return taskOf(t, h.store, h.tenant, hourly.ID) }

	if code, _ := ask(h.token, hourly.ID); code != http.StatusNotFound {
		t.Errorf("one that this server does not run: %d", code)
	}
	hourly.IfAsked(ctx, f) // it never ran, so there is no row
	hourly.Once(ctx, f)
	if code, _ := ask(h.tokenFor(auth.RoleMaintainer, "mia@acme.example"), hourly.ID); code != http.StatusForbidden {
		t.Errorf("a maintainer: %d", code)
	}
	if code, body := ask(h.token, hourly.ID); code != http.StatusTooManyRequests || !strings.Contains(body, "task-cooldown") {
		t.Errorf("a moment after a run: %d %s", code, body)
	}
	older := func() {
		if _, err := h.pool.Exec(ctx, `UPDATE scheduled_task SET started_at = now() - interval '6 minutes'`); err != nil {
			t.Fatal(err)
		}
	}
	older()
	hourly.IfAsked(ctx, f)
	if ran != 1 {
		t.Errorf("nobody asked, and it ran %d times", ran)
	}
	if !task().CanRun {
		t.Error("the button is not there")
	}
	if code, body := ask(h.token, hourly.ID); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, body)
	}
	if got := task(); got.RequestedAt == nil || got.CanRun {
		t.Errorf("asked for: %+v", got)
	}
	if code, body := ask(h.token, hourly.ID); code != http.StatusConflict || !strings.Contains(body, "task-busy") {
		t.Errorf("asked twice: %d %s", code, body)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range 5 { // every replica looks
		wg.Go(func() {
			hourly.IfAsked(ctx, func(context.Context) { mu.Lock(); ran++; mu.Unlock(); time.Sleep(50 * time.Millisecond) })
		})
	}
	wg.Wait()
	if ran != 2 {
		t.Errorf("one request made %d runs", ran-1)
	}
	if got := task(); got.RequestedAt != nil || got.LastOK == nil || !*got.LastOK {
		t.Errorf("after it: %+v", got)
	}
	// A replica that saw the request, and got the lock only after another one had answered it.
	older()
	if code, body := ask(h.token, hourly.ID); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, body)
	}
	cfg := h.pool.Config()
	looks := 0
	cfg.PrepareConn = func(context.Context, *pgx.Conn) (bool, error) {
		if looks++; looks == 2 { // the first is the look without the lock, the second takes the lock
			hourly.IfAsked(ctx, f)
		}
		return true, nil
	}
	late, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	slow := hourly
	slow.Pool = late
	slow.IfAsked(ctx, f)
	if looks != 2 || ran != 3 {
		t.Errorf("%d looks, and one request made %d runs", looks, ran-2)
	}
	older()
	hourly.Once(ctx, func(context.Context) {
		if _, err := h.pool.Exec(ctx, `UPDATE scheduled_task SET started_at = now() - interval '6 minutes'`); err != nil {
			t.Error(err)
		}
		if code, body := ask(h.token, hourly.ID); code != http.StatusConflict || !strings.Contains(body, "task-busy") {
			t.Errorf("while it runs: %d %s", code, body)
		}
		if task().CanRun {
			t.Error("the button is there while it runs")
		}
	})

	often := schedule.Task{ID: "test_often2", Lock: 0x7465_7374_0012, Every: 5 * time.Minute, Pool: h.pool}
	feeds := schedule.Task{ID: schedule.Feeds, Lock: 0x7465_7374_0013, Every: time.Hour, Pool: h.pool}
	for _, x := range []schedule.Task{often, feeds} {
		x.Once(ctx, func(context.Context) {})
		older()
		if code, body := ask(h.token, x.ID); code != http.StatusConflict || !strings.Contains(body, "task-not-offered") || taskOf(t, h.store, h.tenant, x.ID).CanRun {
			t.Errorf("%s: %d %s", x.ID, code, body)
		}
	}
	if n := h.count(`SELECT count(*) FROM scheduled_task WHERE requested_at IS NOT NULL`); n != 0 {
		t.Errorf("%d requests are left", n)
	}
}

// Three failures in a row are one message, and the first good run after it is another.
func TestTaskAlerts_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	if err := schedule.Keep(ctx, h.pool, []string{}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = schedule.Keep(ctx, h.pool, []string{}) }()
	other := &domain.Tenant{ID: uuid.New(), Slug: "ot-" + uuid.NewString()[:8], DisplayName: "Other", CreatedAt: time.Now().UTC()}
	if err := h.sys.CreateTenant(ctx, other); err != nil {
		t.Fatal(err)
	}
	reports := schedule.Task{ID: schedule.Reports, Lock: 0x7465_7374_0021, Every: time.Hour, Pool: h.pool}
	dedup := schedule.Task{ID: schedule.Dedup, Lock: 0x7465_7374_0022, Every: time.Minute, Pool: h.pool}
	feeds := schedule.Task{ID: schedule.Feeds, Lock: 0x7465_7374_0023, Every: time.Hour, Pool: h.pool}
	bad := func(ctx context.Context) { schedule.FailFor(ctx, h.tenant, errors.New("https://10.0.0.7 said no")) }
	all := func(ctx context.Context) { schedule.Fail(ctx, context.DeadlineExceeded) }
	good := func(context.Context) {}
	tell := func() (out []string) {
		t.Helper()
		if _, err := h.scorer.AnnounceTasks(ctx, h.tenant); err != nil {
			t.Fatal(err)
		}
		rows, _ := h.pool.Query(ctx, `DELETE FROM notification WHERE tenant_id = $1 RETURNING kind || ': ' || title || ' | ' || body`, h.tenant)
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	want := func(what string, got []string, parts ...string) {
		t.Helper()
		if len(got) != len(parts) {
			t.Fatalf("%s: %q", what, got)
		}
		for i := range parts {
			if !strings.HasPrefix(got[i], parts[i]) {
				t.Errorf("%s: %q, want %q", what, got[i], parts[i])
			}
		}
	}

	reports.Once(ctx, bad)
	reports.Once(ctx, bad)
	want("two failures", tell())
	reports.Once(ctx, good)
	reports.Once(ctx, bad)
	reports.Once(ctx, bad)
	want("two and two are not in a row", tell())
	reports.Once(ctx, bad)
	if ids, err := h.sys.TenantsWithTaskNews(ctx); err != nil || !slices.Equal(ids, []uuid.UUID{h.tenant}) {
		t.Errorf("who is told: %v, %v", ids, err)
	}
	got := tell()
	want("three", got, "task_failing: A scheduled task keeps failing: Scheduled reports | Scheduled reports: failed 3 times in a row. The cause is in")
	if strings.Contains(got[0], "10.0.0.7") {
		t.Error("the message holds the error")
	}
	reports.Once(ctx, bad)
	want("once for a series", tell())
	reports.Once(ctx, good)
	want("it works again", tell(), "task_recovered: A scheduled task works again: Scheduled reports")
	reports.Once(ctx, good)
	want("and that once", tell())

	for range 3 {
		reports.Once(ctx, all)
		dedup.Once(ctx, all)
		feeds.Once(ctx, all)
	}
	want("many at once are one message, and the feeds have their own", tell(), "task_failing: 2 scheduled tasks keep failing | Matching between tools: failed 3 times in a row. The database did not")
	if n := h.count(`SELECT count(*) FROM scheduled_task_streak WHERE tenant_id = $1 AND failures = 3 AND NOT told`, other.ID); n != 2 {
		t.Errorf("a failure of all is the other tenant's too: %d", n)
	}
	reports.Once(ctx, good)
	reports.Once(ctx, bad)
	want("a good run between two bad ones, and nobody looked", tell())
	if err := schedule.Keep(ctx, h.pool, []string{}); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT count(*) FROM scheduled_task_streak`); n != 0 {
		t.Errorf("a task that is switched off left %d streaks", n)
	}
}

func TestSilentSources_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	days := func(n int) *domain.IngestionPolicy { return &domain.IngestionPolicy{MaxSilenceDays: &n} }
	source := func(name string, p *domain.IngestionPolicy) {
		if _, err := h.sys.SaveScanSource(ctx, h.tenant, name, "", p); err != nil {
			t.Fatal(err)
		}
	}
	source("nightly", days(2))
	source("quiet", nil)
	for _, s := range []string{"nightly", "quiet"} {
		if r := h.send(s, "sarif", policyReport(t), domain.UploadContext{Repository: "github.com/acme/silent", Branch: "main"}); r.Status != domain.RunCompleted {
			t.Fatalf("%+v", r)
		}
	}
	now := time.Now().UTC()
	look := func(at time.Time) []string {
		t.Helper()
		if _, err := h.scorer.WarnSilentSources(ctx, h.tenant, at); err != nil {
			t.Fatal(err)
		}
		rows, _ := h.pool.Query(ctx, `DELETE FROM notification WHERE tenant_id = $1 AND kind = 'source_silent' RETURNING title || ' | ' || body || ' | ' || link`, h.tenant)
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	day := 24 * time.Hour
	if got := look(now.Add(2*day - time.Hour)); len(got) != 0 {
		t.Errorf("within the two days: %q", got)
	}
	got := look(now.Add(2*day + time.Hour))
	if len(got) != 1 || !strings.Contains(got[0], "stopped reporting on") || !strings.Contains(got[0], "2 days ago") || !strings.Contains(got[0], "The source nightly allows 2.") || !strings.Contains(got[0], "/applications/") {
		t.Errorf("after them, and only the source that says how long: %q", got)
	}
	if got := look(now.Add(9 * day)); len(got) != 0 {
		t.Errorf("a second time: %q", got)
	}
	h.send("nightly", "sarif", policyReport(t), domain.UploadContext{Repository: "github.com/acme/silent", Branch: "main"})
	if got := look(now); len(got) != 0 || h.count(`SELECT count(*) FROM source_silence WHERE tenant_id = $1`, h.tenant) != 0 {
		t.Errorf("it reports again: %q", got)
	}
	if got := look(now.Add(3 * day)); len(got) != 1 {
		t.Errorf("and stops again: %q", got)
	}

	// Reports that were never read are not a tool that stopped. This source has no other report on the application.
	source("broken", days(2))
	h.send("broken", "sarif", []byte(`{"version":"2.1.0","runs":[{"tool":`), domain.UploadContext{Repository: "github.com/acme/silent", Branch: "main"})
	if got := look(now.Add(4 * day)); len(got) != 0 {
		t.Errorf("a tool whose report was never read: %q", got)
	}
	h.send("broken", "sarif", policyReport(t), domain.UploadContext{Repository: "github.com/acme/silent", Branch: "main"})
	if got := look(now.Add(4 * day)); len(got) != 1 || !strings.Contains(got[0], "The source broken allows 2.") {
		t.Errorf("and once one was read: %q", got)
	}
	source("nightly", days(30))
	source("broken", days(30))
	look(now.Add(4 * day))
	if n := h.count(`SELECT count(*) FROM source_silence WHERE tenant_id = $1`, h.tenant); n != 0 {
		t.Errorf("a longer silence is allowed now, and %d stay told", n)
	}
	source("nightly", days(1))
	if _, err := h.pool.Exec(ctx, `UPDATE scan_source SET disabled_at = now() WHERE tenant_id = $1 AND name = 'nightly'`, h.tenant); err != nil {
		t.Fatal(err)
	}
	if got := look(now.Add(9 * day)); len(got) != 0 {
		t.Errorf("a source that was removed: %q", got)
	}
}
