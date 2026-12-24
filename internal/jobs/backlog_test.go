package jobs_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"rampart/internal/jobs"
	"rampart/internal/telemetry"
)

// The answer is what the chart's ScaledObject reads: the names reports and other are a contract (D243).
func TestBacklogHandler(t *testing.T) {
	ask := func(read func(context.Context) (jobs.Backlog, error)) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		jobs.BacklogHandler(read).ServeHTTP(w, httptest.NewRequest("GET", "/backlog", nil))
		return w
	}
	w := ask(func(ctx context.Context) (jobs.Backlog, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 3*time.Second {
			t.Error("the count has no time limit shorter than the autoscaler's")
		}
		return jobs.Backlog{Reports: 7, Other: 2, Queues: map[string]jobs.QueueLoad{"parse": {Waiting: 4, Running: 3}}}, nil
	})
	if got, want := strings.TrimSpace(w.Body.String()), `{"reports":7,"other":2,"queues":{"parse":{"waiting":4,"running":3}}}`; w.Code != http.StatusOK || got != want {
		t.Errorf("got %d %s, want %s", w.Code, got, want)
	}
	// A zero would take the workers away while the database is only slow.
	w = ask(func(context.Context) (jobs.Backlog, error) {
		return jobs.Backlog{}, errors.New("dial tcp 10.0.0.5:5432: refused")
	})
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "10.0.0.5") || strings.Contains(w.Body.String(), "reports") {
		t.Errorf("when it cannot be read: %d %s", w.Code, w.Body)
	}
}

func TestBacklogJobCounts(t *testing.T) {
	got := jobs.Backlog{Queues: map[string]jobs.QueueLoad{"notify": {Waiting: 4, Running: 3}}}.JobCounts()
	want := []telemetry.JobCount{{Queue: "notify", State: "waiting", N: 4}, {Queue: "notify", State: "running", N: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
