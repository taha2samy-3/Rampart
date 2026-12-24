package store_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"rampart/internal/config"
	"rampart/internal/jobs"
	"rampart/internal/store"
	"rampart/internal/targets"
)

// The queue is one for the whole database, so what earlier tests left in it goes first.
func emptyQueue(t *testing.T, ctx context.Context, s *store.PostgresStore) {
	t.Helper()
	if _, err := s.Pool().Exec(ctx, `DELETE FROM river.river_job`); err != nil {
		t.Fatal(err)
	}
}

func newQueue(t *testing.T, ctx context.Context, s *store.PostgresStore, h jobs.ParseHandler, opts ...jobs.Option) *jobs.RiverQueue {
	t.Helper()
	q, err := jobs.NewRiverQueue(ctx, s.Pool(), "", jobs.NewWorkers(h), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func addReport(t *testing.T, ctx context.Context, q *jobs.RiverQueue) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if err := q.EnqueueParse(ctx, jobs.ParseJobArgs{IngestRunID: id, TenantID: uuid.New()}); err != nil {
		t.Fatal(err)
	}
	return id
}

func within(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within %s: %s", d, what)
		}
	}
}

func jobState(t *testing.T, ctx context.Context, s *store.PostgresStore, run uuid.UUID) (state string, attempt int) {
	t.Helper()
	if err := s.Pool().QueryRow(ctx, `SELECT state, attempt FROM river.river_job WHERE args->>'ingest_run_id' = $1`, run.String()).Scan(&state, &attempt); err != nil {
		t.Fatal(err)
	}
	return state, attempt
}

// D243: the backlog is the work that is due or running. It is read with the application role.
func TestWorkers_Backlog(t *testing.T) {
	ctx := context.Background()
	app, _ := setupStores(t, ctx)
	emptyQueue(t, ctx, app)
	q := newQueue(t, ctx, app, nil, jobs.InsertOnly())

	b, err := q.Backlog(ctx)
	if err != nil || b.Reports != 0 || b.Other != 0 || len(b.Queues) != 5 {
		t.Fatalf("an empty queue: %+v, %v", b, err)
	}
	set := func(sql string) uuid.UUID {
		t.Helper()
		id := addReport(t, ctx, q)
		if _, err := app.Pool().Exec(ctx, `UPDATE river.river_job SET `+sql+` WHERE args->>'ingest_run_id' = $1`, id.String()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	addReport(t, ctx, q)
	set(`state = 'running', attempt = 1, attempted_at = now()`)
	set(`state = 'retryable', scheduled_at = now() - interval '1 minute'`) // no worker is there to make it available
	set(`state = 'scheduled', scheduled_at = now() - interval '1 minute'`)
	// None of these is work now.
	set(`state = 'retryable', scheduled_at = now() + interval '1 hour'`)
	set(`state = 'scheduled', scheduled_at = now() + interval '1 hour'`)
	set(`state = 'completed', finalized_at = now()`)
	set(`state = 'discarded', finalized_at = now()`)
	set(`state = 'cancelled', finalized_at = now()`)
	set(`queue = 'of_another_version'`)
	// Two of the light ones.
	set(`queue = 'notify'`)
	set(`queue = 'analysis', state = 'running', attempt = 1, attempted_at = now()`)

	b, err = q.Backlog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if b.Reports != 4 || b.Other != 2 {
		t.Errorf("reports %d, other %d; want 4 and 2", b.Reports, b.Other)
	}
	for name, want := range map[string]jobs.QueueLoad{"parse": {Waiting: 3, Running: 1}, "notify": {Waiting: 1}, "analysis": {Running: 1}, "default": {}, "advisory": {}} {
		if got, there := b.Queues[name]; !there || got != want {
			t.Errorf("%s: %+v (there: %v), want %+v", name, got, there, want)
		}
	}
	if _, there := b.Queues["of_another_version"]; there {
		t.Error("a queue that nobody works on is counted")
	}

	gone, stop := context.WithCancel(ctx)
	stop()
	if b, err := q.Backlog(gone); err == nil {
		t.Errorf("a failed count gave %+v and no error", b)
	}
}

// D243: a process that only adds jobs leaves them to a worker, also those whose time came while there was no worker.
func TestWorkers_AddHereRunThere(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, _ := setupStores(t, ctx)
	emptyQueue(t, ctx, app)
	var ran atomic.Int32
	count := func(context.Context, jobs.ParseJobArgs, int) error { ran.Add(1); return nil }

	web := newQueue(t, ctx, app, count, jobs.InsertOnly())
	if err := web.Start(ctx); err != nil {
		t.Fatalf("starting a process that only adds jobs: %v", err)
	}
	addReport(t, ctx, web)
	due := addReport(t, ctx, web)
	if _, err := app.Pool().Exec(ctx, `UPDATE river.river_job SET state = 'scheduled', scheduled_at = now() - interval '1 minute' WHERE args->>'ingest_run_id' = $1`, due.String()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond) // the queue is asked every second
	if n := ran.Load(); n != 0 {
		t.Fatalf("the process that only adds jobs ran %d", n)
	}

	worker := newQueue(t, ctx, app, count, jobs.StopTimeout(5*time.Second))
	if err := worker.Start(ctx); err != nil {
		t.Fatal(err)
	}
	within(t, 30*time.Second, "the worker ran both", func() bool { return ran.Load() == 2 })
	within(t, 10*time.Second, "nothing is left", func() bool { b, err := web.Backlog(ctx); return err == nil && b.Reports == 0 })
	for _, q := range []*jobs.RiverQueue{worker, web} {
		if err := q.Stop(ctx); err != nil {
			t.Errorf("stop: %v", err)
		}
	}
}

// D243: a process that is told to stop takes no new job and finishes the one it has. A job that is too slow for that is given
// back with all its attempts. (Without StopTimeout a job is cut off at once, and that costs it an attempt.)
func TestWorkers_StopLetsAJobFinish(t *testing.T) {
	ctx := context.Background()
	app, _ := setupStores(t, ctx)
	for _, c := range []struct {
		name    string
		timeout time.Duration
		state   string
		attempt int // what it has used up
		within  time.Duration
	}{
		{"in time", 20 * time.Second, "completed", 1, 15 * time.Second},
		{"too slow", 300 * time.Millisecond, "given back", 0, 5 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			emptyQueue(t, ctx, app)
			began := make(chan struct{}, 2)
			q := newQueue(t, ctx, app, func(ctx context.Context, _ jobs.ParseJobArgs, _ int) error {
				began <- struct{}{}
				select {
				case <-time.After(2 * time.Second):
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}, jobs.StopTimeout(c.timeout), jobs.ParallelReports(1))
			running, signal := context.WithCancel(ctx)
			defer signal()
			run := addReport(t, ctx, q)
			if err := q.Start(running); err != nil {
				t.Fatal(err)
			}
			<-began
			next := addReport(t, ctx, q)
			start := time.Now()
			signal()
			stopCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := q.Stop(stopCtx); err != nil {
				t.Fatalf("stop: %v", err)
			}
			if took := time.Since(start); took > c.within {
				t.Errorf("stopping took %s", took)
			}
			state, attempt := jobState(t, ctx, app, run)
			if state == "available" || state == "retryable" {
				state = "given back"
			}
			if state != c.state || attempt != c.attempt {
				t.Errorf("the job is %s after attempt %d, want %s after %d", state, attempt, c.state, c.attempt)
			}
			if state, attempt := jobState(t, ctx, app, next); state != "available" || attempt != 0 {
				t.Errorf("the next job is %s after attempt %d: it was started after the signal", state, attempt)
			}
		})
	}
}

// D243: a process reads as many reports at once as it was told.
func TestWorkers_ParallelReports(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, _ := setupStores(t, ctx)
	emptyQueue(t, ctx, app)
	var now, most, done atomic.Int32
	q := newQueue(t, ctx, app, func(context.Context, jobs.ParseJobArgs, int) error {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		time.Sleep(300 * time.Millisecond)
		now.Add(-1)
		done.Add(1)
		return nil
	}, jobs.ParallelReports(2), jobs.StopTimeout(time.Second))
	for range 6 {
		addReport(t, ctx, q)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	within(t, 30*time.Second, "all six are read", func() bool { return done.Load() == 6 })
	_ = q.Stop(ctx)
	if most.Load() != 2 {
		t.Errorf("%d reports at once, want 2", most.Load())
	}
}

// D243, the whole of it: one process with the web targets and one worker. The first answers people and leaves the job alone;
// the second has no web port and runs it; both say how much work there is.
func TestWorkers_TwoProcesses(t *testing.T) {
	ctx := context.Background()
	app, _ := setupStores(t, ctx)
	emptyQueue(t, ctx, app)
	_, appURL := getTestPostgresURLs(t)
	objects := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer objects.Close()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(addr, path string) (int, string) {
		res, err := client.Get("http://" + addr + path)
		if err != nil {
			return 0, ""
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	start := func(target string) (cfg *config.Config, stop func()) {
		t.Helper()
		free := func() string {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			return l.Addr().String()
		}
		cfg = config.DefaultConfig()
		cfg.Target, cfg.Operator.Mode, cfg.Database.AutoMigrate = target, "off", false
		cfg.Server.HTTPAddr, cfg.Server.OpsAddr = free(), free()
		cfg.Database.URL, cfg.Database.SystemURL = appURL, withCreds(appURL, "rampart_system", "rampart_system_pw")
		cfg.ObjectStorage.Endpoint = objects.URL
		running, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- targets.NewRunner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(running) }()
		t.Cleanup(cancel)
		within(t, 30*time.Second, target+" is ready", func() bool {
			select {
			case err := <-done:
				t.Fatalf("%s stopped: %v", target, err)
			default:
			}
			s, _ := get(cfg.Server.OpsAddr, "/readyz")
			return s == http.StatusOK
		})
		return cfg, func() {
			t.Helper()
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("%s: %v", target, err)
				}
			case <-time.After(20 * time.Second):
				t.Errorf("%s did not stop", target)
			}
		}
	}
	notifications := func(addr string) (waiting, running int64) {
		t.Helper()
		s, body := get(addr, "/backlog")
		var b jobs.Backlog
		if err := json.Unmarshal([]byte(body), &b); s != http.StatusOK || err != nil {
			t.Fatalf("/backlog: %d %s", s, body)
		}
		return b.Queues[jobs.NotifyQueue].Waiting, b.Queues[jobs.NotifyQueue].Running
	}

	web, stopWeb := start("ingest-gateway,query-api,web-ui")
	defer stopWeb()
	if s, _ := get(web.Server.HTTPAddr, "/api/v1/ui-config"); s != http.StatusOK {
		t.Errorf("the web process at its API: %d", s)
	}
	// A message for a connector that is gone: the job that needs nothing from outside.
	add := newQueue(t, ctx, app, nil, jobs.InsertOnly())
	if _, err := add.Client().Insert(ctx, jobs.NotifyDeliveryArgs{TenantID: uuid.New(), Connector: "gone", Message: json.RawMessage(`{}`)}, &river.InsertOpts{Queue: jobs.NotifyQueue}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	if waiting, running := notifications(web.Server.OpsAddr); waiting != 1 || running != 0 {
		t.Fatalf("with no worker: %d wait and %d run, want 1 and 0", waiting, running)
	}

	worker, stopWorker := start("worker")
	within(t, 20*time.Second, "the worker ran it", func() bool { w, r := notifications(web.Server.OpsAddr); return w+r == 0 })
	var state string
	if err := app.Pool().QueryRow(ctx, `SELECT state FROM river.river_job WHERE queue = $1`, jobs.NotifyQueue).Scan(&state); err != nil || state != "completed" {
		t.Errorf("the job is %q, %v", state, err)
	}
	if w, r := notifications(worker.Server.OpsAddr); w+r != 0 {
		t.Errorf("the worker counts %d and %d", w, r)
	}
	if s, _ := get(worker.Server.HTTPAddr, "/"); s != 0 {
		t.Errorf("the worker answers at the web port: %d", s)
	}
	stopWorker()
	if s, _ := get(web.Server.HTTPAddr, "/api/v1/ui-config"); s != http.StatusOK {
		t.Errorf("the web process after the worker stopped: %d", s)
	}
}
