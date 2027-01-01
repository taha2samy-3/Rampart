package telemetry

import (
	"context"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Application metrics. They use the global meter, which delegates to the provider installed by
// Setup, so they can be declared at package level and recorded before or after Setup.
var (
	meter = otel.Meter("rampart")

	// ingestRuns counts finished ingest runs by final status (rampart_ingest_runs_total).
	ingestRuns, _ = meter.Int64Counter("rampart.ingest.runs",
		metric.WithDescription("Ingest runs finished, by final status."))
	// ingestFindings counts findings touched by ingest runs, by outcome (rampart_ingest_findings_total).
	ingestFindings, _ = meter.Int64Counter("rampart.ingest.findings",
		metric.WithDescription("Findings processed by ingest runs, by outcome: created, updated, untouched, reactivated, closed."))

	// ticketDispatches tracks ticket dispatch attempts (rampart_ticket_dispatches_total).
	ticketDispatches, _ = meter.Int64Counter("rampart.ticket.dispatches",
		metric.WithDescription("Ticket dispatch attempts by status."))

	// connectorStatus tracks connector health status (rampart_connector_status).
	connectorStatus, _ = meter.Int64UpDownCounter("rampart.connector.status",
		metric.WithDescription("Connector health status (1=connected, 0=unhealthy)."))

	// heldClosePending tracks pending mass-close batches (rampart_held_close_pending).
	heldClosePending, _ = meter.Int64UpDownCounter("rampart.held_close.pending",
		metric.WithDescription("Held close batches awaiting review."))

	// feedSyncs tracks vulnerability intelligence feed sync attempts (rampart_feed_syncs_total), by feed and status
	// (success or failure). The failure rate is rampart_feed_syncs_total{status="failure"}.
	feedSyncs, _ = meter.Int64Counter("rampart.feed.syncs",
		metric.WithDescription("Vulnerability intelligence feed sync attempts, by feed and status (success, failure)."))
	// feedSyncDuration is how long a feed's step of a round took (rampart_feed_sync_duration_seconds).
	feedSyncDuration, _ = meter.Float64Histogram("rampart.feed.sync.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Duration of one feed's sync step, by feed."),
		metric.WithExplicitBucketBoundaries(1, 5, 15, 30, 60, 120, 300, 600, 1200, 1800))
	// feedLastSuccess is when a feed last synced successfully (rampart_feed_last_success_seconds): the alert that catches a
	// feed that has silently stopped, which a counter of failures cannot (a feed that is never tried fails nothing).
	feedLastSuccess, _ = meter.Float64Gauge("rampart.feed.last.success",
		metric.WithUnit("s"),
		metric.WithDescription("Unix time of the last successful sync of a feed, by feed."))
	// feedRecords counts the records a feed wrote (rampart_feed_records_synced_total).
	feedRecords, _ = meter.Int64Counter("rampart.feed.records.synced",
		metric.WithDescription("Records written by feed syncs, by feed."))
	// findingsRekeyed counts findings renamed or merged after an identifier became an alias (rampart_findings_rekeyed_total).
	findingsRekeyed, _ = meter.Int64Counter("rampart.findings.rekeyed",
		metric.WithDescription("Findings re-keyed after an identifier became an alias of a CVE, by outcome (renamed, merged)."))
)

// logins counts sign-in attempts (rampart_auth_logins_total), by method and result.
var logins, _ = meter.Int64Counter("rampart.auth.logins",
	metric.WithDescription("Sign-in attempts, by method (local, oidc) and result (success, failure, locked, rate_limited)."))

// RecordLogin records a sign-in attempt.
func RecordLogin(ctx context.Context, method, result string) {
	logins.Add(ctx, 1, metric.WithAttributes(attribute.String("method", method), attribute.String("result", result)))
}

// RecordIngestRun records a finished run.
func RecordIngestRun(ctx context.Context, status string) {
	ingestRuns.Add(ctx, 1, metric.WithAttributes(attribute.String("status", status)))
}

// RecordIngestOutcome records how many findings a run created, updated, and so on.
func RecordIngestOutcome(ctx context.Context, outcome string, n int) {
	if n > 0 {
		ingestFindings.Add(ctx, int64(n), metric.WithAttributes(attribute.String("outcome", outcome)))
	}
}

// RecordTicketDispatch records an attempt to dispatch a ticket.
func RecordTicketDispatch(ctx context.Context, connector, status string) {
	ticketDispatches.Add(ctx, 1, metric.WithAttributes(
		attribute.String("connector", connector),
		attribute.String("status", status),
	))
}

// RecordConnectorStatus records the health status of a connector (1 for ok, 0 for failure).
func RecordConnectorStatus(ctx context.Context, connectorName, connectorType string, connected bool) {
	val := int64(0)
	if connected {
		val = 1
	}
	connectorStatus.Add(ctx, val, metric.WithAttributes(
		attribute.String("connector_name", connectorName),
		attribute.String("connector_type", connectorType),
	))
}

// AddHeldClosePending updates the count of pending held close batches.
func AddHeldClosePending(ctx context.Context, delta int64) {
	heldClosePending.Add(ctx, delta)
}

// RecordFeedSync records an attempt to synchronize a threat feed.
func RecordFeedSync(ctx context.Context, feed, status string) {
	feedSyncs.Add(ctx, 1, metric.WithAttributes(
		attribute.String("feed", feed),
		attribute.String("status", status),
	))
}

// RecordFeedLastSuccess records when a feed last synced successfully.
func RecordFeedLastSuccess(ctx context.Context, feed string, at time.Time) {
	feedLastSuccess.Record(ctx, float64(at.Unix()), metric.WithAttributes(attribute.String("feed", feed)))
}

// RecordFeedDuration records how long one feed's step of a sync round took.
func RecordFeedDuration(ctx context.Context, feed string, d time.Duration) {
	feedSyncDuration.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("feed", feed)))
}

// RecordFeedRecords records the records a feed wrote in a round.
func RecordFeedRecords(ctx context.Context, feed string, n int64) {
	if n > 0 {
		feedRecords.Add(ctx, n, metric.WithAttributes(attribute.String("feed", feed)))
	}
}

// RecordFindingsRekeyed records findings re-keyed by an alias change, by outcome.
func RecordFindingsRekeyed(ctx context.Context, outcome string, n int) {
	if n > 0 {
		findingsRekeyed.Add(ctx, int64(n), metric.WithAttributes(attribute.String("outcome", outcome)))
	}
}

// versionComparisons counts the advisory ranges the built-in matcher checked with the ecosystem comparator (docs/54 W1,
// rampart_matcher_version_comparisons_total), by mode (shadow, ecosystem) and outcome: agreed (both comparators decide the
// same), disagreed (the ecosystem comparator decides otherwise than the old one) and not_compared (the version or the ecosystem
// cannot be read, so nothing is matched by a guess). In shadow mode, disagreed is the evidence for switching the default;
// in ecosystem mode it counts the decisions that changed.
var versionComparisons, _ = meter.Int64Counter("rampart.matcher.version.comparisons",
	metric.WithDescription("Advisory ranges checked by the ecosystem version comparator, by mode (shadow, ecosystem) and outcome (agreed, disagreed, not_compared)."))

// RecordVersionComparison records one analysis's comparison report. checked counts every range looked at; disagreed and
// notCompared are among them, and the rest agreed.
func RecordVersionComparison(ctx context.Context, mode string, checked, disagreed, notCompared int) {
	add := func(outcome string, n int) {
		if n > 0 {
			versionComparisons.Add(ctx, int64(n), metric.WithAttributes(attribute.String("mode", mode), attribute.String("outcome", outcome)))
		}
	}
	add("agreed", checked-disagreed-notCompared)
	add("disagreed", disagreed)
	add("not_compared", notCompared)
}

// JobCount is how many jobs of a queue are waiting or running.
type JobCount struct {
	Queue string
	State string // waiting, running
	N     int64
}

// ObserveJobs exports the job queues (rampart_jobs), by queue and state. read is called at every scrape; a failure leaves the
// metric out of that scrape, because a zero would say that there is no work. The queues are shared, so every process reports
// the same numbers: use max, not sum.
func ObserveJobs(read func(context.Context) ([]JobCount, error)) (stop func(), err error) {
	g, err := meter.Int64ObservableGauge("rampart.jobs",
		metric.WithDescription("Background jobs of the whole installation, by queue and state (waiting: due and not started, running)."))
	if err != nil {
		return nil, err
	}
	reg, err := meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		counts, err := read(ctx)
		if err != nil {
			return err
		}
		for _, c := range counts {
			o.ObserveInt64(g, c.N, metric.WithAttributes(attribute.String("queue", c.Queue), attribute.String("state", c.State)))
		}
		return nil
	}, g)
	if err != nil {
		return nil, err
	}
	return func() { _ = reg.Unregister() }, nil
}

// ObserveTickets exports how many tickets wait to be opened (rampart_ticket_outbox_depth) and when the oldest of them was asked for
// (rampart_ticket_outbox_oldest_timestamp_seconds, left out while none waits). Like rampart_jobs it is read at every scrape and is about the
// whole installation: use max, not sum.
func ObserveTickets(read func(context.Context) (waiting int64, oldest *time.Time, err error)) (stop func(), err error) {
	depth, err := meter.Int64ObservableGauge("rampart.ticket.outbox.depth",
		metric.WithDescription("Tickets of the whole installation that wait to be opened."))
	if err != nil {
		return nil, err
	}
	age, err := meter.Float64ObservableGauge("rampart.ticket.outbox.oldest.timestamp",
		metric.WithUnit("s"),
		metric.WithDescription("Unix time at which the oldest of the waiting tickets was asked for."))
	if err != nil {
		return nil, err
	}
	reg, err := meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		n, oldest, err := read(ctx)
		if err != nil {
			return err
		}
		o.ObserveInt64(depth, n)
		if oldest != nil {
			o.ObserveFloat64(age, float64(oldest.UnixMilli())/1000)
		}
		return nil
	}, depth, age)
	if err != nil {
		return nil, err
	}
	return func() { _ = reg.Unregister() }, nil
}
