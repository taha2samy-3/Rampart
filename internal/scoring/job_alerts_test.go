package scoring

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/schedule"
)

func TestTaskMessage(t *testing.T) {
	one := []domain.TaskNews{{ID: schedule.Tickets, Failures: 3, Reason: schedule.ReasonDatabase}}
	two := append(one, domain.TaskNews{ID: "from_a_newer_server", Failures: 4})
	for name, c := range map[string]struct {
		got         *domain.Notification
		kind, title string
		body        string
	}{
		"one":       {taskMessage(false, one), domain.NotifyTaskFailing, "A scheduled task keeps failing: Tickets", "Tickets: failed 3 times in a row. The database did not answer in time."},
		"two":       {taskMessage(false, two), domain.NotifyTaskFailing, "2 scheduled tasks keep failing", "from_a_newer_server: failed 4 times in a row. The cause is in the server's log."},
		"one works": {taskMessage(true, one), domain.NotifyTaskRecovered, "A scheduled task works again: Tickets", ""},
		"two work":  {taskMessage(true, two), domain.NotifyTaskRecovered, "2 scheduled tasks work again", "Tickets\nfrom_a_newer_server"},
	} {
		if c.got.Kind != c.kind || c.got.Title != c.title || !strings.Contains(c.got.Body, c.body) || (c.body == "" && c.got.Body != "") || c.got.Link != "/jobs?tab=schedule" {
			t.Errorf("%s: %+v", name, c.got)
		}
	}
}

func TestSilentMessage(t *testing.T) {
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	app := uuid.New()
	x := domain.SilentSource{Source: "nightly", ApplicationID: app, ApplicationName: "shop", Tool: "trivy", LastReportAt: now.Add(-49 * time.Hour), Days: 1}
	n := silentMessage([]domain.SilentSource{x}, now)
	if n.Title != "trivy stopped reporting on shop" || n.Body != "trivy on shop: the last report was 2 days ago, on 8 March 2027. The source nightly allows 1." || n.Link != "/applications/"+app.String() || n.Kind != domain.NotifySourceSilent {
		t.Errorf("%+v", n)
	}
	many := make([]domain.SilentSource, maxNamed+3)
	for i := range many {
		many[i] = x
	}
	n = silentMessage(many, now)
	if n.Title != "23 scanners stopped reporting" || strings.Count(n.Body, "trivy on shop") != maxNamed || !strings.HasSuffix(n.Body, "And 3 more.") || n.Link != "/ingestion" {
		t.Errorf("%+v", n)
	}
	if n = silentMessage(many[:maxNamed], now); strings.Contains(n.Body, "more") {
		t.Errorf("all are named: %s", n.Body)
	}
}
