package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

func addJob(t *testing.T, pool *pgxpool.Pool, kind, state string, attempt int, args map[string]any, finished bool) {
	t.Helper()
	b, _ := json.Marshal(args)
	var end any
	if finished {
		end = time.Now().Add(-time.Hour)
	}
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO river.river_job (kind, state, attempt, max_attempts, args, queue, attempted_at, finalized_at, scheduled_at)
		VALUES ($1, $2::river.river_job_state, $3::int, 25, $4, 'nobody-works-on-this', CASE WHEN $3::int > 0 THEN now() - interval '61 minutes' END, $5, now() + interval '5 minutes')`,
		kind, state, attempt, b, end); err != nil {
		t.Fatal(err)
	}
}

// The queue as a member sees it: real reports through the real queue, and jobs in every other state beside those of another tenant.
func TestJobs_TheQueueOfATenant_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	emptyQueue(t, ctx, h.sys)
	uctx := domain.UploadContext{Repository: "github.com/acme/jobs", Branch: "main"}
	good := h.send("default", "sarif", policyReport(t), uctx)
	h.send("default", "sarif", []byte(`{"version":"2.1.0","runs":[{"tool":`), uctx)
	for range 100 { // the run says how it went a moment before its job ends
		if h.count(`SELECT count(*) FROM river.river_job WHERE state = 'running' AND args->>'tenant_id' = $1::uuid::text`, h.tenant) == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	mine, theirs := map[string]any{"tenant_id": h.tenant.String()}, map[string]any{"tenant_id": uuid.NewString()}
	with := func(m map[string]any, kv ...string) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	for range 3 {
		addJob(t, h.pool, "parse", "available", 0, with(mine, "ingest_run_id", uuid.NewString()), false)
		addJob(t, h.pool, "parse", "available", 0, with(theirs, "ingest_run_id", uuid.NewString()), false)
	}
	addJob(t, h.pool, "parse", "running", 1, with(theirs, "ingest_run_id", good.ID.String()), false)
	addJob(t, h.pool, "analyze_sbom", "running", 1, with(mine, "analyzer_name", "oss-index", "sbom_id", uuid.NewString()), false)
	addJob(t, h.pool, "analyze_sbom", "retryable", 2, with(mine, "analyzer_name", "trivy", "sbom_id", uuid.NewString()), false)
	addJob(t, h.pool, "analyze_sbom", "available", 1, with(mine, "analyzer_name", "trivy", "sbom_id", uuid.NewString()), false) // a retry that is due
	addJob(t, h.pool, "notify_delivery", "discarded", 8, with(mine, "connector", "on-call", "message", "secret text"), true)
	addJob(t, h.pool, "notify_delivery", "completed", 1, with(theirs, "connector", "their-slack"), true)
	addJob(t, h.pool, "advisory_refresh", "available", 0, map[string]any{"vulnerability_id": "CVE-2026-1"}, false)

	code, body := h.call("GET", "/api/v1/jobs", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	for _, secret := range []string{"their-slack", "secret text"} {
		if strings.Contains(string(body), secret) {
			t.Errorf("the answer holds %q: %s", secret, body)
		}
	}
	var got struct {
		domain.JobBoard
		Schedule []domain.ScheduledTask `json:"schedule"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	type counts struct{ running, waiting, retrying int64 }
	want := map[string]counts{domain.JobReport: {0, 3, 0}, domain.JobAnalysis: {1, 0, 2}, domain.JobNotification: {0, 0, 0}}
	if len(got.Lanes) != 3 {
		t.Fatalf("lanes %+v", got.Lanes)
	}
	for _, l := range got.Lanes {
		if (counts{l.Running, l.Waiting, l.Retrying}) != want[l.Kind] {
			t.Errorf("%s: %+v, want %+v", l.Kind, l, want[l.Kind])
		}
	}
	if len(got.Running) != 1 || got.Running[0].Name != "oss-index" || got.Running[0].State != domain.JobRunning || got.Running[0].DurationMs != nil {
		t.Errorf("running %+v", got.Running)
	}

	if len(got.Recent) != 5 {
		t.Fatalf("recent %+v", got.Recent)
	}
	bad, ok := got.Recent[0], got.Recent[1] // the newest first
	if bad.State != domain.JobFailed || bad.Error == "" || bad.RunID == nil || *bad.RunID == good.ID {
		t.Errorf("the report that could not be read: %+v", bad)
	}
	if ok.State != domain.JobDone || ok.Error != "" || ok.RunID == nil || *ok.RunID != good.ID || ok.ApplicationName == "" || ok.ApplicationSlug == "" || ok.Name == "" || ok.DurationMs == nil || *ok.DurationMs < 0 {
		t.Errorf("the good report: %+v", ok)
	}
	if last := got.Lanes[0].Last; last == nil || last.ID != bad.ID || last.State != domain.JobFailed {
		t.Errorf("the last report: %+v", last)
	}
	retries, gone := 0, 0
	for _, j := range got.Recent[2:] {
		switch {
		case j.State == domain.JobRetry && j.Name == "trivy" && j.NextTryAt != nil:
			retries++
		case j.State == domain.JobFailed && j.Kind == domain.JobNotification && j.Name == "on-call" && j.Attempt == 8 && j.ApplicationID == nil:
			gone++
		}
	}
	if retries != 2 || gone != 1 {
		t.Errorf("retries %d, given up %d: %+v", retries, gone, got.Recent[2:])
	}
	emptyQueue(t, ctx, h.sys)
}

// At most twenty jobs are listed, the newest of all kinds.
func TestJobs_TheListIsShort_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	appStore, sys := setupStores(t, ctx)
	emptyQueue(t, ctx, sys)
	tenant := uuid.New()
	for _, kind := range []string{"parse", "notify_delivery"} {
		if _, err := sys.Pool().Exec(ctx, `
			INSERT INTO river.river_job (kind, state, attempt, max_attempts, args, queue, attempted_at, finalized_at)
			SELECT $1, 'completed', 1, 8, jsonb_build_object('tenant_id', $2::text, 'connector', 'c' || n, 'ingest_run_id', gen_random_uuid()), 'q',
			       now() - n * interval '1 minute', now() - n * interval '1 minute' FROM generate_series(1, 30) n`, kind, tenant); err != nil {
			t.Fatal(err)
		}
	}
	b, err := appStore.TenantJobs(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Recent) != 20 {
		t.Fatalf("%d jobs", len(b.Recent))
	}
	for i := 1; i < len(b.Recent); i++ {
		if b.Recent[i].At.After(b.Recent[i-1].At) {
			t.Fatalf("not the newest first: %v after %v", b.Recent[i].At, b.Recent[i-1].At)
		}
	}
	if oldest := time.Since(b.Recent[19].At); oldest > 11*time.Minute {
		t.Errorf("the twentieth is %s old: the list is not of the newest", oldest)
	}
	emptyQueue(t, ctx, sys)
}

func taskOf(t *testing.T, s *store.PostgresStore, tenant uuid.UUID, id string) *domain.ScheduledTask {
	t.Helper()
	all, err := s.ScheduledTasks(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	for i := range all {
		if all[i].ID == id {
			return &all[i]
		}
	}
	return nil
}

func TestScheduledTasks_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	appStore, sys := setupStores(t, ctx)
	pool := sys.Pool()
	if err := schedule.Keep(ctx, pool, []string{}); err != nil {
		t.Fatal(err)
	}
	a, b := uuid.New(), uuid.New()
	hourly := schedule.Task{ID: "test_hourly", Lock: 0x7465_7374_0001, Every: time.Hour, Pool: pool}

	t.Run("one that never ran is not listed", func(t *testing.T) {
		if got := taskOf(t, appStore, a, hourly.ID); got != nil {
			t.Errorf("%+v", got)
		}
	})
	t.Run("while it runs, and only one at a time", func(t *testing.T) {
		second := false
		hourly.Once(ctx, func(context.Context) {
			if got := taskOf(t, appStore, a, hourly.ID); got == nil || got.State != "running" || got.LastAt != nil || got.LastOK != nil {
				t.Errorf("%+v", got)
			}
			hourly.Once(ctx, func(context.Context) { second = true })
		})
		if second {
			t.Error("a second replica ran it at the same time")
		}
		got := taskOf(t, appStore, a, hourly.ID)
		if got.SteadySince == nil || got.State != "idle" || got.LastOK == nil || !*got.LastOK || got.DurationMs == nil || len(got.Runs) != 1 || !got.Runs[0].OK || got.EverySeconds != 3600 {
			t.Errorf("after it: %+v", got)
		}
		if d := time.Until(*got.NextAt); d < 59*time.Minute || d > time.Hour {
			t.Errorf("the next is in %s", d)
		}
	})
	t.Run("a failure is of the tenant it happened to", func(t *testing.T) {
		hourly.Once(ctx, func(ctx context.Context) { schedule.FailFor(ctx, b, errors.New("10.0.0.7 refused")) })
		ok, bad := taskOf(t, appStore, a, hourly.ID), taskOf(t, appStore, b, hourly.ID)
		if !*ok.LastOK || ok.Reason != "" || !ok.Runs[1].OK {
			t.Errorf("for the other tenant it went well: %+v", ok)
		}
		if *bad.LastOK || bad.Reason != schedule.ReasonOther || bad.Runs[1].OK || !bad.Runs[0].OK {
			t.Errorf("for this one it did not: %+v", bad)
		}
		hourly.Once(ctx, func(ctx context.Context) { schedule.Fail(ctx, context.DeadlineExceeded) })
		if got := taskOf(t, appStore, a, hourly.ID); *got.LastOK || got.Reason != schedule.ReasonDatabase {
			t.Errorf("a failure of all: %+v", got)
		}
		hourly.Once(ctx, func(context.Context) {})
		if got := taskOf(t, appStore, b, hourly.ID); !*got.LastOK || got.Reason != "" || len(got.Runs) != 4 {
			t.Errorf("the next good run clears it: %+v", got)
		}
	})
	t.Run("a server that stopped in the middle", func(t *testing.T) {
		before := taskOf(t, appStore, a, hourly.ID)
		stop, cancel := context.WithCancel(ctx)
		hourly.Once(stop, func(context.Context) { cancel() })
		got := taskOf(t, appStore, a, hourly.ID)
		if got.State != "idle" || !got.LastAt.Equal(*before.LastAt) || len(got.Runs) != len(before.Runs) {
			t.Errorf("it is not running, and the last run is the one that ended: %+v", got)
		}
	})
	t.Run("a frequent one keeps only its failures", func(t *testing.T) {
		often := schedule.Task{ID: "test_often", Lock: 0x7465_7374_0002, Every: time.Minute, Pool: pool}
		often.Once(ctx, func(context.Context) {})
		often.Once(ctx, func(ctx context.Context) { schedule.FailFor(ctx, b, errors.New("x")) })
		if got := taskOf(t, appStore, a, often.ID); len(got.Runs) != 0 || !*got.LastOK {
			t.Errorf("another tenant's failure is not listed: %+v", got)
		}
		if got := taskOf(t, appStore, b, often.ID); len(got.Runs) != 1 || got.Runs[0].OK {
			t.Errorf("%+v", got)
		}
	})
	t.Run("late, and runs of yesterday go", func(t *testing.T) {
		hourly.Record(ctx, schedule.Result{Started: time.Now().Add(-26 * time.Hour)})
		if got := taskOf(t, appStore, a, hourly.ID); got.State != "late" {
			t.Errorf("%+v", got)
		}
		hourly.Record(ctx, schedule.Result{Started: time.Now().Add(-61 * time.Minute)}) // a little over is not late
		if got := taskOf(t, appStore, a, hourly.ID); got.State != "idle" {
			t.Errorf("%+v", got)
		}
		var old int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM scheduled_task_run WHERE task_id = $1 AND started_at < now() - interval '25 hours'`, hourly.ID).Scan(&old); err != nil || old != 0 {
			t.Errorf("%d old runs are kept, %v", old, err)
		}
	})
	t.Run("since when it comes round without a gap", func(t *testing.T) {
		since := func() time.Time { return *taskOf(t, appStore, a, "test_often").SteadySince }
		often := schedule.Task{ID: "test_often", Lock: 0x7465_7374_0002, Every: time.Minute, Pool: pool}
		first := since()
		often.Once(ctx, func(context.Context) {})
		if !since().Equal(first) {
			t.Errorf("no gap, and it begins again: %v, then %v", first, since())
		}
		often.Record(ctx, schedule.Result{Started: time.Now().Add(-time.Hour)})
		often.Once(ctx, func(context.Context) {})
		if !since().After(first) {
			t.Errorf("an hour without a run, and it still says since %v", since())
		}
	})
	t.Run("a round of the feeds", func(t *testing.T) {
		enrich.RecordRound(ctx, pool, 6*time.Hour, nil, nil) // no feed was due
		if got := taskOf(t, appStore, a, schedule.Feeds); got != nil {
			t.Errorf("nothing was read: %+v", got)
		}
		enrich.RecordRound(ctx, pool, 6*time.Hour, []enrich.FeedResult{{Feed: "kev", Duration: 2 * time.Second}, {Feed: "osv", Duration: 3 * time.Second, Err: errors.New("HTTP 403")}}, nil)
		if got := taskOf(t, appStore, a, schedule.Feeds); got == nil || *got.LastOK || *got.DurationMs != 5000 {
			t.Errorf("%+v", got)
		}
	})
	t.Run("the application role reads and does not write", func(t *testing.T) {
		if _, err := appStore.Pool().Exec(ctx, `UPDATE scheduled_task SET failed = false`); err == nil {
			t.Error("the application role changed a record")
		}
	})
	t.Run("one that is switched off is forgotten", func(t *testing.T) {
		if err := schedule.Keep(ctx, pool, []string{"test_often"}); err != nil {
			t.Fatal(err)
		}
		if taskOf(t, appStore, a, hourly.ID) != nil || taskOf(t, appStore, a, "test_often") == nil {
			t.Error("Keep left the wrong ones")
		}
		_ = schedule.Keep(ctx, pool, []string{})
	})
}
