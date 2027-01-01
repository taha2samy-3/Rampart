package domain

import (
	"time"

	"github.com/google/uuid"
)

// The kinds of queued work (D261).
const (
	JobReport       = "report"       // reads a report
	JobAnalysis     = "analysis"     // looks for vulnerabilities in an SBOM
	JobNotification = "notification" // sends a message
)

// The states of a queued job as the web app names them.
const (
	JobRunning = "running"
	JobWaiting = "waiting"
	JobRetry   = "retry" // the last attempt failed and there will be another
	JobDone    = "done"
	JobFailed  = "failed" // and not tried again
)

// Why a notification was not sent (D267).
const (
	SendRefused      = "refused"       // the service answered and did not take the message
	SendNotReachable = "not_reachable" // nothing answered at the address
	SendTimedOut     = "timed_out"
	SendCredentials  = "credentials" // they are missing, or the service refused them
	SendNotAllowed   = "not_allowed" // Rampart may not call the address (D69)
	SendOther        = "other"
)

// BackgroundJob is one job of the queue.
type BackgroundJob struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	State string `json:"state"`
	// Name is the tool whose report is read, the analyzer, or the notifier. It is empty while a report's tool is not known.
	Name string `json:"name"`
	// ApplicationID, ApplicationName and ApplicationSlug are the application it is about; a notification has none.
	ApplicationID   *uuid.UUID `json:"application_id,omitempty"`
	ApplicationName string     `json:"application_name,omitempty"`
	ApplicationSlug string     `json:"application_slug,omitempty"`
	// RunID is the ingest run of a report.
	RunID       *uuid.UUID `json:"run_id,omitempty"`
	Attempt     int        `json:"attempt"`
	MaxAttempts int        `json:"max_attempts"`
	// Error is what the run or the analysis says about its failure. A notification has a Reason instead.
	Error string `json:"error,omitempty"`
	// Reason is the class of a notification's failure. The error can hold an address or a secret, so it is only in the server's log.
	Reason string `json:"reason,omitempty"`
	// CanRetry says that it failed for good and may be asked for again (D267).
	CanRetry bool `json:"can_retry"`
	// At is when it started (running) or when its last attempt ended.
	At         time.Time  `json:"at"`
	DurationMs *int64     `json:"duration_ms,omitempty"`
	NextTryAt  *time.Time `json:"next_try_at,omitempty"`
}

// JobLane is one kind of queued work: how much of it there is, and the last job that ended.
type JobLane struct {
	Kind     string         `json:"kind"`
	Running  int64          `json:"running"`
	Waiting  int64          `json:"waiting"`
	Retrying int64          `json:"retrying"`
	Last     *BackgroundJob `json:"last,omitempty"`
}

// JobBoard is the queued work of one tenant.
type JobBoard struct {
	Lanes   []JobLane       `json:"lanes"`
	Running []BackgroundJob `json:"running"` // the longest-running first
	Recent  []BackgroundJob `json:"recent"`  // the newest first
}

// ScheduledTask is something Rampart does by itself at an interval, and how its last run went for the tenant that asks.
type ScheduledTask struct {
	ID           string `json:"id"`
	EverySeconds int64  `json:"every_seconds"`
	// State is running, late (it did not run when it was due) or idle.
	State  string     `json:"state"`
	LastAt *time.Time `json:"last_at,omitempty"` // when the last run ended
	// LastOK is absent until a run ended.
	LastOK     *bool      `json:"last_ok,omitempty"`
	Reason     string     `json:"reason,omitempty"` // of a failure: database or other; the error itself is in the server's log
	DurationMs *int64     `json:"duration_ms,omitempty"`
	NextAt     *time.Time `json:"next_at,omitempty"`
	// CanRun says that it may be asked for now, ahead of its time; RequestedAt that it was, and has not begun (D267).
	CanRun      bool       `json:"can_run"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	// SteadySince is since when it has come round without a gap, so that a task whose good runs are not listed can be drawn.
	SteadySince *time.Time `json:"steady_since,omitempty"`
	// Runs are those of the last day, the oldest first. Of a task that runs every few minutes only those that failed.
	Runs []ScheduledTaskRun `json:"runs"`
}

// ScheduledTaskRun is one run of a task.
type ScheduledTaskRun struct {
	At time.Time `json:"at"`
	OK bool      `json:"ok"`
}

// TaskNews is a scheduled task that a tenant is told about: it failed three times in a row, or it works again (Failures is 0).
type TaskNews struct {
	ID       string
	Failures int
	Reason   string
}

// SilentSource is a tool that reported on an application and stopped, for longer than its source allows.
type SilentSource struct {
	Source          string
	ApplicationID   uuid.UUID
	ApplicationName string
	Tool            string
	LastReportAt    time.Time
	Days            int
}
