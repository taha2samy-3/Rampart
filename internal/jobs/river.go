package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

var (
	// ErrNoHandler fails a job instead of acknowledging work nobody did: River retries it
	// (25 attempts) until a handler is registered.
	ErrNoHandler = errors.New("jobs: no handler registered for this job kind")

	ErrConcurrencyLimitExceeded = errors.New("jobs: tenant queue concurrency limit exceeded")
)

// RiverQueue implements JobQueue on top of River (D2, D4, D25).
type RiverQueue struct {
	client *river.Client[pgx.Tx]
	pool   *pgxpool.Pool
	works  bool // false: jobs are added here and run by another process (D243)
}

// ParseQueue holds the reports to read.
const ParseQueue = "parse"

// queueWorkers is every queue and how many of its jobs one process runs at once.
var queueWorkers = map[string]int{
	river.QueueDefault: 50,
	ParseQueue:         20,
	NotifyQueue:        20,
	AnalysisQueue:      10,
	AdvisoryQueue:      5,
}

// JobTimeout is the longest one job may run. River cancels a job after one minute by default. A parse job streams a report
// of up to 512 MiB (D6) and must not be cut off mid-merge; progress is committed per batch, so a retry resumes safely.
const JobTimeout = 30 * time.Minute

// Option changes how a process takes part in the queue.
type Option func(*options)

type options struct {
	insertOnly      bool
	stopTimeout     time.Duration
	parallelReports int
}

// InsertOnly makes a process that adds jobs and runs none: other processes are the workers (D243).
func InsertOnly() Option { return func(o *options) { o.insertOnly = true } }

// StopTimeout is how long running jobs may still finish after the process is told to stop. Without it they are cut off at
// once, and each loses one of its attempts.
func StopTimeout(d time.Duration) Option { return func(o *options) { o.stopTimeout = d } }

// ParallelReports is how many reports this process reads at once. Zero keeps the default.
func ParallelReports(n int) Option { return func(o *options) { o.parallelReports = n } }

// NewRiverQueue initializes the River job queue with optional LISTEN/NOTIFY or poll-only fallback (D4).
func NewRiverQueue(ctx context.Context, pool *pgxpool.Pool, directURL string, workers *river.Workers, opts ...Option) (*RiverQueue, error) {
	var o options
	for _, set := range opts {
		set(&o)
	}
	if pool == nil {
		return nil, fmt.Errorf("jobs: database connection pool is required")
	}

	if workers == nil {
		workers = NewWorkers(nil)
	}

	driver := riverpgxv5.New(pool)

	cfg := &river.Config{
		Workers:           workers,
		FetchPollInterval: 1 * time.Second,
		JobTimeout:        JobTimeout,
		SoftStopTimeout:   o.stopTimeout,
		Schema:            "river", // doc 12; keep in sync with store.RiverSchema
	}
	if !o.insertOnly { // a client without queues only adds jobs
		cfg.Queues = make(map[string]river.QueueConfig, len(queueWorkers))
		for name, n := range queueWorkers {
			if name == ParseQueue && o.parallelReports > 0 {
				n = o.parallelReports
			}
			cfg.Queues[name] = river.QueueConfig{MaxWorkers: n}
		}
	}

	// D4 line 55: If no direct URL, River runs in poll-only mode
	if directURL == "" {
		cfg.PollOnly = true
	}

	client, err := river.NewClient(driver, cfg)
	if err != nil {
		return nil, fmt.Errorf("jobs: failed to initialize river client: %w", err)
	}

	return &RiverQueue{
		client: client,
		pool:   pool,
		works:  !o.insertOnly,
	}, nil
}

// Client returns the underlying River client.
func (q *RiverQueue) Client() *river.Client[pgx.Tx] {
	return q.client
}

// Start begins processing River jobs. In a process that only adds jobs there is nothing to start.
func (q *RiverQueue) Start(ctx context.Context) error {
	if !q.works {
		return nil
	}
	return q.client.Start(ctx)
}

// Stop gracefully drains and stops the River client.
func (q *RiverQueue) Stop(ctx context.Context) error {
	if !q.works {
		return nil
	}
	return q.client.Stop(ctx)
}

// EnqueueParse inserts a ParseJob into River with UniqueOpts (D2 line 23).
func (q *RiverQueue) EnqueueParse(ctx context.Context, args ParseJobArgs) error {
	_, err := q.client.Insert(ctx, args, &river.InsertOpts{
		Queue: ParseQueue,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
		MaxAttempts: ParseMaxAttempts,
	})
	return err
}

// EnqueueParseTx enqueues a ParseJob inside an ongoing transaction (D2 line 23).
func (q *RiverQueue) EnqueueParseTx(ctx context.Context, tx pgx.Tx, args ParseJobArgs) error {
	_, err := q.client.InsertTx(ctx, tx, args, &river.InsertOpts{
		Queue: ParseQueue,
		UniqueOpts: river.UniqueOpts{
			ByArgs: true,
		},
		MaxAttempts: ParseMaxAttempts,
	})
	return err
}

// RetryJobTx puts a job that ended back in the queue, inside an open transaction. One that used up its attempts gets one more.
func (q *RiverQueue) RetryJobTx(ctx context.Context, tx pgx.Tx, id int64) error {
	_, err := q.client.JobRetryTx(ctx, tx, id)
	return err
}

// AcquireTenantSlot enforces per-tenant queue concurrency using the tenant_queue_limit semaphore (D25 line 434).
func AcquireTenantSlot(ctx context.Context, pool *pgxpool.Pool, tenantID uuid.UUID, queueName string) (func(), error) {
	if pool == nil || tenantID == uuid.Nil {
		return func() {}, nil
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("jobs: failed to begin semaphore transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Ensure tenant_queue_limit row exists
	ensureQuery := `
		INSERT INTO tenant_queue_limit (tenant_id, queue_name, max_concurrency, current_concurrency)
		VALUES ($1, $2, 5, 0)
		ON CONFLICT (tenant_id, queue_name) DO NOTHING`
	if _, err := tx.Exec(ctx, ensureQuery, tenantID, queueName); err != nil {
		return nil, fmt.Errorf("jobs: failed to ensure semaphore entry: %w", err)
	}

	var maxConcurrency, currentConcurrency int
	lockQuery := `
		SELECT max_concurrency, current_concurrency
		FROM tenant_queue_limit
		WHERE tenant_id = $1 AND queue_name = $2
		FOR UPDATE`
	if err := tx.QueryRow(ctx, lockQuery, tenantID, queueName).Scan(&maxConcurrency, &currentConcurrency); err != nil {
		return nil, fmt.Errorf("jobs: failed to lock tenant semaphore: %w", err)
	}

	if currentConcurrency >= maxConcurrency {
		return nil, ErrConcurrencyLimitExceeded
	}

	// Increment
	incQuery := `
		UPDATE tenant_queue_limit
		SET current_concurrency = current_concurrency + 1
		WHERE tenant_id = $1 AND queue_name = $2`
	if _, err := tx.Exec(ctx, incQuery, tenantID, queueName); err != nil {
		return nil, fmt.Errorf("jobs: failed to acquire concurrency slot: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("jobs: failed to commit concurrency acquisition: %w", err)
	}

	release := func() {
		relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		decQuery := `
			UPDATE tenant_queue_limit
			SET current_concurrency = GREATEST(0, current_concurrency - 1)
			WHERE tenant_id = $1 AND queue_name = $2`
		_, _ = pool.Exec(relCtx, decQuery, tenantID, queueName)
	}

	return release, nil
}

// ParseMaxAttempts is the River retry budget of a parse job (D17: 25 with exponential backoff).
const ParseMaxAttempts = 25

// PermanentError marks a failure no retry can fix (an unparseable report, a hash mismatch, an unknown
// format, D17). The worker cancels the job instead of retrying it, and the ingest run carries Code.
type PermanentError struct {
	Code string // stable, typed: sha256_mismatch, size_mismatch, parse_error, unsupported_format, ...
	Err  error
}

func (e *PermanentError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// IsPermanent reports whether err is, or wraps, a PermanentError.
func IsPermanent(err error) bool {
	var p *PermanentError
	return errors.As(err, &p)
}

// ParseHandler processes one parse job. attempt starts at 1.
type ParseHandler func(ctx context.Context, args ParseJobArgs, attempt int) error

// ParseWorker processes parse jobs via River.
type ParseWorker struct {
	river.WorkerDefaults[ParseJobArgs]
	Handle ParseHandler
}

func (w *ParseWorker) Work(ctx context.Context, job *river.Job[ParseJobArgs]) error {
	if w.Handle == nil {
		return ErrNoHandler
	}
	err := w.Handle(ctx, job.Args, job.Attempt)
	if IsPermanent(err) {
		return river.JobCancel(err) // retrying cannot help
	}
	return err
}

// NewWorkers builds the worker set. A kind with no handler fails its jobs (ErrNoHandler) instead of
// pretending to have done the work.
func NewWorkers(parse ParseHandler, notify ...*NotifyDeliveryWorker) *river.Workers {
	return NewWorkersWithAnalysis(parse, nil, notify...)
}

// NewWorkersWithAnalysis is NewWorkers with the worker that analyses SBOMs and refreshes advisories.
func NewWorkersWithAnalysis(parse ParseHandler, analysis *AnalyzeSBOMWorker, notify ...*NotifyDeliveryWorker) *river.Workers {
	return NewWorkersWithAdvisory(parse, analysis, nil, notify...)
}

// NewWorkersWithAdvisory builds workers including the advisory refresh worker.
func NewWorkersWithAdvisory(parse ParseHandler, analysis *AnalyzeSBOMWorker, advisory *AdvisoryRefreshWorker, notify ...*NotifyDeliveryWorker) *river.Workers {
	w := river.NewWorkers()
	river.AddWorker(w, &ParseWorker{Handle: parse})
	nw := &NotifyDeliveryWorker{}
	if len(notify) > 0 && notify[0] != nil {
		nw = notify[0]
	}
	river.AddWorker(w, nw)
	if analysis == nil {
		analysis = &AnalyzeSBOMWorker{}
	}
	river.AddWorker(w, analysis)
	if advisory == nil {
		advisory = &AdvisoryRefreshWorker{}
	}
	river.AddWorker(w, advisory)
	return w
}

// TxParseEnqueuer enqueues a parse job inside an open transaction, so the job and the ingest run it
// belongs to commit together or not at all (D2). RiverQueue implements it.
type TxParseEnqueuer interface {
	EnqueueParseTx(ctx context.Context, tx pgx.Tx, args ParseJobArgs) error
}
