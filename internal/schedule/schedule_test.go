package schedule

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestReason(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"a time that ran out":      {fmt.Errorf("listing: %w", context.DeadlineExceeded), ReasonDatabase},
		"a cancelled statement":    {fmt.Errorf("x: %w", &pgconn.PgError{Code: "57014"}), ReasonDatabase},
		"too many connections":     {&pgconn.PgError{Code: "53300"}, ReasonDatabase},
		"a database that restarts": {&pgconn.PgError{Code: "57P03"}, ReasonDatabase},
		"no connection":            {fmt.Errorf("x: %w", &pgconn.ConnectError{}), ReasonDatabase},
		"a wrong statement":        {&pgconn.PgError{Code: "42601"}, ReasonOther},
		"anything else":            {errors.New("https://10.0.0.7 said no"), ReasonOther},
	} {
		if got := Reason(c.err); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestFailures(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	r := &run{}
	ctx := context.WithValue(context.Background(), runKey{}, r)
	FailFor(ctx, a, nil) // nothing went wrong
	if len(r.tenants) != 0 {
		t.Fatalf("no error is no failure: %+v", r)
	}
	FailFor(ctx, a, errors.New("x"))
	FailFor(ctx, a, context.DeadlineExceeded)
	FailFor(ctx, b, errors.New("x"))
	if r.failed || len(r.tenants) != 2 || r.reason != ReasonOther {
		t.Errorf("two tenants, the first reason: %+v", r)
	}
	Fail(ctx, errors.New("x"))
	if !r.failed {
		t.Error("it failed for everyone")
	}
	Fail(context.Background(), errors.New("x")) // outside a run: nothing, and no panic
}

// One process without PostgreSQL has no lock and keeps no record, and the task still runs.
func TestWithoutADatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	Task{ID: Reports, Every: time.Millisecond}.Loop(ctx, func(ctx context.Context) {
		Fail(ctx, errors.New("x"))
		if n++; n == 3 {
			cancel()
		}
	})
	if n < 3 {
		t.Errorf("ran %d times, want now and at every interval", n)
	}
	Task{ID: Reports}.Record(context.Background(), Result{})
}

// Every task has a name for the messages.
func TestNames(t *testing.T) {
	for _, id := range []string{Feeds, Deadlines, Acceptances, Exceptions, Dedup, Tickets, Reports, Analyses, PackageVersions, ReportIngest, ClusterReports, Retention, Compliance} {
		if Names[id] == "" {
			t.Errorf("%s has none", id)
		}
	}
	if len(Names) != 13 {
		t.Errorf("%d names: a task without a constant, or one that this test does not know", len(Names))
	}
}
