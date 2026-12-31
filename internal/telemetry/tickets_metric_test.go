package telemetry_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rampart/internal/telemetry"
)

// D281: the alert RampartTicketOutboxStalled reads these two names. Nobody wrote them before, so it could never fire.
func TestObserveTickets(t *testing.T) {
	p := provider(t)
	scrape := func() string {
		w := httptest.NewRecorder()
		p.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		return w.Body.String()
	}
	at := time.Unix(1_800_000_000, 0)
	n, oldest, fail := int64(3), &at, error(nil)
	stop, err := telemetry.ObserveTickets(func(context.Context) (int64, *time.Time, error) { return n, oldest, fail })
	if err != nil {
		t.Fatal(err)
	}
	if out := scrape(); !strings.Contains(out, "\nrampart_ticket_outbox_depth 3") || !strings.Contains(out, "\nrampart_ticket_outbox_oldest_timestamp_seconds 1.8e+09") {
		t.Errorf("three wait:\n%s", grepLines(out, "rampart_ticket"))
	}
	n, oldest = 0, nil
	if out := scrape(); !strings.Contains(out, "\nrampart_ticket_outbox_depth 0") || strings.Contains(out, "\nrampart_ticket_outbox_oldest") {
		t.Errorf("none waits:\n%s", grepLines(out, "rampart_ticket"))
	}
	fail = errors.New("no database")
	if out := scrape(); strings.Contains(out, "\nrampart_ticket_outbox") || !strings.Contains(out, "go_goroutines") {
		t.Errorf("when they cannot be counted:\n%s", grepLines(out, "rampart_ticket"))
	}
	fail = nil
	stop()
	if out := scrape(); strings.Contains(out, "\nrampart_ticket_outbox") {
		t.Error("the metric is still there after it was stopped")
	}
}
