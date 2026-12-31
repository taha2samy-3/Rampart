package store_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analysis"
	"rampart/internal/collector"
	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	regsweep "rampart/internal/registry/sweep"
	"rampart/internal/retention"
	"rampart/internal/schedule"
	"rampart/internal/scoring"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// brokenLists is the store of a database that answers nothing a sweep begins with.
type brokenLists struct{ *store.PostgresStore }

var errBroken = errors.New("dial tcp 10.0.0.7:5432: refused")

func (brokenLists) ListTenantIDs(context.Context) ([]uuid.UUID, error) { return nil, errBroken }
func (brokenLists) TenantsWithDueAcceptances(context.Context, time.Time) ([]uuid.UUID, error) {
	return nil, errBroken
}
func (brokenLists) TenantsWithExceptions(context.Context) ([]uuid.UUID, error) { return nil, errBroken }
func (brokenLists) TenantsWithDedup(context.Context) ([]uuid.UUID, error)      { return nil, errBroken }
func (brokenLists) ScheduledReports(context.Context) ([]store.ScheduledReport, error) {
	return nil, errBroken
}
func (brokenLists) ListPendingTickets(context.Context, time.Time, int) ([]store.PendingTicket, error) {
	return nil, errBroken
}
func (brokenLists) ListClusterScanSources(context.Context) ([]domain.StoredPolicyObject, error) {
	return nil, errBroken
}

// Every task that Rampart runs by itself says so when its work could not begin, and says nothing of the kind when it could.
// A new task goes in here: the test compares the list with the constants.
func TestScheduledLoops_RecordHowTheyWent_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	appStore, sys := setupStores(t, ctx)
	pool := sys.Pool()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := scoring.New(appStore, enrich.NewFeedSyncer(pool), scoring.NewDBPolicy(appStore))
	wf := workflow.New(appStore)
	type st interface {
		store.Store
		connectors.TicketStore
		analysis.Store
		ingest.ReportIngestSource
		collector.SourceLister
		regsweep.Store
	}
	loops := func(s st) map[string]func(context.Context) {
		return map[string]func(context.Context){
			schedule.Deadlines:   func(c context.Context) { scoring.RunSweeper(c, sc, s, pool, time.Hour, quiet) },
			schedule.Acceptances: func(c context.Context) { workflow.RunExpirySweeper(c, wf, s, pool, time.Hour, quiet) },
			schedule.Exceptions:  func(c context.Context) { workflow.RunExceptionSync(c, wf, s, pool, time.Hour, quiet) },
			schedule.Dedup:       func(c context.Context) { workflow.RunCrossToolSync(c, wf, s, pool, time.Hour, quiet) },
			// No ticket system: the tests of a shard share one database, and a ticket that another test left due is not opened here.
			schedule.Tickets: func(c context.Context) { connectors.RunTicketSweeper(c, s, noTracker{}, wf, pool, time.Hour, quiet) },
			schedule.Reports: func(c context.Context) {
				workflow.RunReports(c, workflow.NewReports(appStore, nil, nil, nil, "", quiet), s, pool, time.Hour, quiet)
			},
			schedule.Analyses: func(c context.Context) {
				analysis.RunSweeper(c, analysis.New(s, nil, nil, appStore, analysis.Config{}, quiet), pool, time.Hour, quiet)
			},
			schedule.PackageVersions: func(c context.Context) { regsweep.Run(c, &regsweep.Sweeper{Store: s, Log: quiet}, pool, time.Hour) },
			schedule.ReportIngest:    func(c context.Context) { ingest.RunReportIngestLoop(c, nil, s, pool, time.Hour, quiet) },
			schedule.ClusterReports: func(c context.Context) {
				(&collector.Collector{Store: sys, Log: quiet, Now: time.Now}).Run(c, s, pool, time.Hour)
			},
			schedule.Retention: func(c context.Context) {
				retention.Run(c, retention.New(appStore, s.ListTenantIDs, nil, nil, domain.DefaultRetentionPolicy(), quiet), pool, time.Hour)
			},
			schedule.Compliance: func(c context.Context) {
				query.NewAPI(appStore, nil).RunComplianceSnapshots(c, s.ListTenantIDs, pool, time.Hour, quiet)
			},
		}
	}
	src, err := os.ReadFile("../schedule/schedule.go")
	if err != nil {
		t.Fatal(err)
	}
	block, _, _ := strings.Cut(string(src)[strings.Index(string(src), "Feeds "):], ")")
	if n := strings.Count(block, `"`) / 2; n != len(loops(brokenLists{sys}))+1 { // the feeds have their own test
		t.Errorf("there are %d tasks and this test runs %d", n, len(loops(brokenLists{sys})))
	}

	// One look at the database for each: the loop is stopped as soon as its first run is written down.
	run := func(t *testing.T, id string, loop func(context.Context)) *domain.ScheduledTask {
		t.Helper()
		if err := schedule.Keep(ctx, pool, []string{}); err != nil {
			t.Fatal(err)
		}
		c, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); loop(c) }()
		defer func() { stop(); <-done }()
		for range 200 {
			if got := taskOf(t, appStore, uuid.New(), id); got != nil && got.LastOK != nil {
				return got
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("no run was recorded in five seconds")
		return nil
	}
	for id, loop := range loops(brokenLists{sys}) {
		t.Run(id+" fails", func(t *testing.T) {
			if got := run(t, id, loop); *got.LastOK || got.Reason == "" || got.EverySeconds != 3600 {
				t.Errorf("%+v", got)
			}
		})
	}
	_ = schedule.Keep(ctx, pool, []string{})
}
