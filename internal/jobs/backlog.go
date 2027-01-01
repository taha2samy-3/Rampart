package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"rampart/internal/telemetry"
)

// QueueLoad is the work of one queue at one moment.
type QueueLoad struct {
	Waiting int64 `json:"waiting"` // due and not started
	Running int64 `json:"running"`
}

// Backlog is the work of every queue at one moment. Reports and Other are what an autoscaler asks for (D243): reports are
// heavy and few run at once in a process, everything else is light. Both count running jobs too, so a process is not taken
// away because the last job has just been started.
type Backlog struct {
	Reports int64                `json:"reports"`
	Other   int64                `json:"other"`
	Queues  map[string]QueueLoad `json:"queues"`
}

// Backlog counts the jobs that are due or running. A job that waits for its time, a retry in an hour for example, is not
// work yet. One whose time has come is counted even while its state still says scheduled or retryable: the process that would
// move it to available is a worker, and with no worker nobody does.
func (q *RiverQueue) Backlog(ctx context.Context) (Backlog, error) {
	b := Backlog{Queues: make(map[string]QueueLoad, len(queueWorkers))}
	for name := range queueWorkers {
		b.Queues[name] = QueueLoad{}
	}
	rows, err := q.pool.Query(ctx, `
		SELECT queue, count(*) FILTER (WHERE state <> 'running'), count(*) FILTER (WHERE state = 'running')
		FROM river.river_job
		WHERE state = 'running' OR (state IN ('available', 'scheduled', 'retryable') AND scheduled_at <= now())
		GROUP BY queue`)
	if err != nil {
		return Backlog{}, fmt.Errorf("jobs: counting the backlog: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var l QueueLoad
		if err := rows.Scan(&name, &l.Waiting, &l.Running); err != nil {
			return Backlog{}, fmt.Errorf("jobs: reading the backlog: %w", err)
		}
		if _, ours := queueWorkers[name]; !ours {
			continue // a queue no process of this version works on: no number of workers would empty it
		}
		b.Queues[name] = l
		if name == ParseQueue {
			b.Reports = l.Waiting + l.Running
		} else {
			b.Other += l.Waiting + l.Running
		}
	}
	if err := rows.Err(); err != nil {
		return Backlog{}, fmt.Errorf("jobs: reading the backlog: %w", err)
	}
	return b, nil
}

// backlogTimeout is shorter than the three seconds after which KEDA gives up on an answer.
const backlogTimeout = 2 * time.Second

// BacklogHandler answers with the backlog as JSON. It is served on the ops port, for an autoscaler. When the backlog cannot
// be read it answers 503 and never zero: zero would take the workers away.
func BacklogHandler(read func(context.Context) (Backlog, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), backlogTimeout)
		defer cancel()
		b, err := read(ctx)
		if err != nil {
			http.Error(w, "the backlog cannot be read", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(b)
	})
}

// JobCounts is the backlog as the metric rampart_jobs wants it.
func (b Backlog) JobCounts() []telemetry.JobCount {
	out := make([]telemetry.JobCount, 0, 2*len(b.Queues))
	for name, l := range b.Queues {
		out = append(out, telemetry.JobCount{Queue: name, State: "waiting", N: l.Waiting}, telemetry.JobCount{Queue: name, State: "running", N: l.Running})
	}
	return out
}
