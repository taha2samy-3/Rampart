package telemetry_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"rampart/internal/telemetry"
)

// D243: rampart_jobs is read at the scrape. When the queue cannot be counted the metric is not there, and the rest is.
func TestObserveJobs(t *testing.T) {
	p := provider(t)
	scrape := func() string {
		w := httptest.NewRecorder()
		p.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		return w.Body.String()
	}
	var fail error
	n := int64(3)
	stop, err := telemetry.ObserveJobs(func(context.Context) ([]telemetry.JobCount, error) {
		return []telemetry.JobCount{{Queue: "parse", State: "waiting", N: n}, {Queue: "parse", State: "running", N: 0}}, fail
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"3", "8"} {
		if out := scrape(); !strings.Contains(out, `rampart_jobs{queue="parse",state="waiting"} `+want) || !strings.Contains(out, `rampart_jobs{queue="parse",state="running"} 0`) {
			t.Errorf("want %s waiting:\n%s", want, grepLines(out, "rampart_jobs"))
		}
		n = 8
	}
	fail = errors.New("no database")
	if out := scrape(); strings.Contains(out, "rampart_jobs{") || !strings.Contains(out, "go_goroutines") {
		t.Errorf("when the queue cannot be counted:\n%s", grepLines(out, "rampart_jobs"))
	}
	fail = nil
	stop()
	if out := scrape(); strings.Contains(out, "rampart_jobs{") {
		t.Error("the metric is still there after it was stopped")
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
