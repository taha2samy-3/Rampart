// Package analysis runs the analyzers on SBOMs the way Dependency-Track does: when an SBOM is uploaded, when a person asks, and on a schedule.
//
// One analysis is one analyzer's work on one SBOM: one call with the whole SBOM, one record of how it went, and one ingest run
// that merges what it found. Findings carry the analyzer as their scanner family ("analyzer:<name>"), so an analyzer closes only what it
// reported itself, and only when it has just answered. An analyzer that fails closes nothing; the job is retried, and the last failure tells
// the tenant.
package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rampart/internal/analyzer/client"
	"rampart/internal/analyzer/matcher"
	"rampart/internal/cron"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
	"rampart/internal/jobs"
	"rampart/internal/normalize"
	"rampart/internal/schedule"
	"rampart/internal/store"
	"rampart/internal/telemetry"
)

// Config sets how often and how much. The zero value is replaced by Dependency-Track's own numbers.
type Config struct {
	// MaxAge is how long an analysis stands before the sweep asks again (Dependency-Track: 24 hours).
	MaxAge time.Duration
	// FailedRetryAfter is how long the sweep waits before it tries an SBOM whose analysis failed through every retry.
	FailedRetryAfter time.Duration
	// MaxInFlight is how many analyses may be queued or running at once, in every tenant (Dependency-Track: 50).
	MaxInFlight int
	// StaleAfter frees an analysis that has been pending or running longer than this: a worker that died leaves one behind.
	StaleAfter time.Duration
	// ManualCooldown is the minimum cooldown between manual analyses of the same application.
	ManualCooldown time.Duration
	// VersionComparison is how the built-in matcher compares versions (docs/54 W1); empty is matcher.CompareEcosystem (D157).
	VersionComparison matcher.Comparison
}

func (c Config) withDefaults() Config {
	if c.MaxAge <= 0 {
		c.MaxAge = 24 * time.Hour
	}
	if c.FailedRetryAfter <= 0 {
		c.FailedRetryAfter = time.Hour
	}
	if c.MaxInFlight <= 0 {
		c.MaxInFlight = 50
	}
	if c.StaleAfter <= 0 {
		c.StaleAfter = domain.AnalysisStaleAfter
	}
	if c.ManualCooldown <= 0 {
		c.ManualCooldown = 5 * time.Minute
	}
	if c.VersionComparison == "" {
		c.VersionComparison = matcher.CompareEcosystem
	}
	return c
}

// Store is what the service reads and writes.
type Store interface {
	domain.AnalyzerStore
	domain.AnalyzerEvents
	domain.AnalysisStore
	GetIngestRun(ctx context.Context, tenantID, runID uuid.UUID) (*domain.IngestRun, error)
	// TenantInternalPackages is Tenant.spec.internalPackages: components that match never leave the cluster (docs/54 W7).
	TenantInternalPackages(ctx context.Context, tenantID uuid.UUID) ([]string, error)
	CreateIngestRun(ctx context.Context, run *domain.IngestRun) error
	ListTenantIDs(ctx context.Context) ([]uuid.UUID, error)
}

// Merger merges findings into the inventory. *ingest.Processor is one.
type Merger interface {
	Process(ctx context.Context, pp ingest.ProcessParams) (ingest.Result, error)
	Finish(ctx context.Context, run *domain.IngestRun, status domain.IngestRunStatus, reason string)
}

// Enqueuer puts an analysis on the queue. *jobs.RiverQueue is one.
type Enqueuer interface {
	EnqueueAnalysis(ctx context.Context, args jobs.AnalyzeSBOMArgs) error
}

// ExternalAnalyzer is the connection to an analyzer service.
type ExternalAnalyzer interface {
	Analyze(ctx context.Context, scanID, assetID string, components []domain.SBOMComponent, options map[string]string) ([]domain.RawFinding, error)
	Close() error
}

// Dialer connects to the analyzer at target; secure asks for TLS.
type Dialer func(target string, secure bool) (ExternalAnalyzer, error)

func dialGRPC(target string, secure bool) (ExternalAnalyzer, error) {
	return client.Dial(target, secure)
}

// Service analyses SBOMs.
type Service struct {
	store      Store
	merger     Merger
	enqueuer   Enqueuer
	advisories matcher.AdvisoryStore
	policies   PolicyStore // nil: the store keeps no component policies
	dial       Dialer
	cfg        Config
	log        *slog.Logger
	now        func() time.Time
}

// New builds the service. advisories is where the built-in matcher reads the advisories from.
func New(store Store, merger Merger, enqueuer Enqueuer, advisories matcher.AdvisoryStore, cfg Config, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	policies, _ := store.(PolicyStore)
	return &Service{store: store, merger: merger, enqueuer: enqueuer, advisories: advisories, policies: policies, dial: dialGRPC, cfg: cfg.withDefaults(), log: log, now: func() time.Time { return time.Now().UTC() }}
}

// SetDialer replaces how analyzer services are reached (a test serves one in the process).
func (s *Service) SetDialer(d Dialer) { s.dial = d }

// SetClock replaces the clock (a test moves time).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// entry is an analyzer the tenant can use, with its spec read.
type entry struct {
	ref      domain.AnalyzerRef
	object   domain.StoredAnalyzerObject
	external *domain.ExternalAnalyzerSpec
	sbom     *domain.SBOMAnalyzerSpec
	enabled  bool
	problem  string // why it cannot be used: the server refused its resource
}

func refOf(o domain.StoredAnalyzerObject) domain.AnalyzerRef {
	kind := "sbom"
	if o.Kind == domain.AnalyzerKindExternal {
		kind = "external"
	}
	return domain.AnalyzerRef{Kind: kind, Scope: o.Origin, Namespace: o.Namespace, Name: o.Name}
}

func readEntry(o domain.StoredAnalyzerObject) entry {
	e := entry{ref: refOf(o), object: o}
	if o.Error != "" {
		e.problem = o.Error
		return e
	}
	if o.Kind == domain.AnalyzerKindExternal {
		var (
			spec domain.ExternalAnalyzerSpec
			err  error
		)
		if o.Origin == "tenant" {
			spec, err = domain.ParseTenantExternalAnalyzerSpec(o.Spec, o.Namespace)
		} else {
			spec, err = domain.ParseExternalAnalyzerSpec(o.Spec, false)
		}
		if err != nil {
			e.problem = err.Error()
			return e
		}
		e.external, e.enabled = &spec, spec.IsEnabled()
		return e
	}
	spec, err := domain.ParseSBOMAnalyzerSpec(o.Spec)
	if err != nil {
		e.problem = err.Error()
		return e
	}
	e.sbom, e.enabled = &spec, spec.IsEnabled()
	return e
}

// analyzers returns the analyzers of a tenant, read.
func (s *Service) analyzers(ctx context.Context, tenantID uuid.UUID) ([]entry, error) {
	objs, err := s.store.ListAnalyzers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(objs))
	for _, o := range objs {
		out = append(out, readEntry(o))
	}
	return out, nil
}

// usable keeps the analyzers that are switched on and accepted.
func usable(all []entry) []entry {
	var out []entry
	for _, e := range all {
		if e.problem == "" && e.enabled {
			out = append(out, e)
		}
	}
	return out
}

// SBOMStored starts the analysis of an SBOM that was just stored, with every analyzer the tenant has (ingest.AnalysisTrigger). The upload is not
// held up by it, and a failure to queue is logged, not returned: the sweep picks the SBOM up.
func (s *Service) SBOMStored(ctx context.Context, tenantID, sbomID uuid.UUID) {
	if _, err := s.DispatchSBOM(ctx, tenantID, sbomID, domain.TriggerUpload); err != nil {
		s.log.Warn("analysis: could not queue the analysis of a new SBOM; the scheduled sweep will", "tenant", tenantID, "sbom", sbomID, "error", err)
	}
}

// DispatchSBOM queues the analysis of one SBOM by every analyzer and component policy of the tenant that is on, and returns how many it queued: an analysis
// already pending or running is not queued twice.
func (s *Service) DispatchSBOM(ctx context.Context, tenantID, sbomID uuid.UUID, trigger domain.AnalysisTrigger) (int, error) {
	all, err := s.analyzers(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	refs := make([]domain.AnalyzerRef, 0, len(all))
	for _, e := range usable(all) {
		refs = append(refs, e.ref)
	}
	queued := 0
	var errs []error
	policies, err := s.componentPolicies(ctx, tenantID)
	if err != nil {
		errs = append(errs, err) // the analyzers still run; the sweep evaluates the policies
	}
	for _, p := range policies {
		if p.active() {
			refs = append(refs, p.ref)
		}
	}
	for _, ref := range refs {
		ok, err := s.enqueueOne(ctx, tenantID, sbomID, ref, trigger)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			queued++
		}
	}
	return queued, errors.Join(errs...)
}

// DispatchAsset queues the newest SBOM of an asset (of every track) for every analyzer that is on: what a person asks for on one application.
func (s *Service) DispatchAsset(ctx context.Context, tenantID, assetID uuid.UUID, trigger domain.AnalysisTrigger) (int, error) {
	boms, err := s.store.LatestSBOMs(ctx, tenantID, &assetID)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, b := range boms {
		n, err := s.DispatchSBOM(ctx, tenantID, b.ID, trigger)
		queued += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return queued, errors.Join(errs...)
}

// ErrNoSuchAnalyzer is returned when an analyzer to run is not one the tenant has.
var ErrNoSuchAnalyzer = domain.ErrNoSuchAnalyzer

// DispatchAnalyzer queues the newest SBOM of every asset for one analyzer: what a person asks for after adding or changing an analyzer.
func (s *Service) DispatchAnalyzer(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, trigger domain.AnalysisTrigger) (int, error) {
	all, err := s.analyzers(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	var found *entry
	for i := range all {
		if all[i].ref == ref {
			found = &all[i]
		}
	}
	if found == nil {
		return 0, ErrNoSuchAnalyzer
	}
	if found.problem != "" || !found.enabled {
		return 0, nil
	}
	boms, err := s.store.LatestSBOMs(ctx, tenantID, nil)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, b := range boms {
		ok, err := s.enqueueOne(ctx, tenantID, b.ID, ref, trigger)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			queued++
		}
	}
	return queued, errors.Join(errs...)
}

// Retry queues one analysis that failed, because a person asks. It reports false when one is already pending or running.
func (s *Service) Retry(ctx context.Context, tenantID, sbomID uuid.UUID, ref domain.AnalyzerRef) (bool, error) {
	return s.enqueueOne(ctx, tenantID, sbomID, ref, domain.TriggerManual)
}

// enqueueOne claims the analysis and queues its job. It reports false, with no error, when one is already pending or running.
func (s *Service) enqueueOne(ctx context.Context, tenantID, sbomID uuid.UUID, ref domain.AnalyzerRef, trigger domain.AnalysisTrigger) (bool, error) {
	rec := domain.SBOMAnalysis{TenantID: tenantID, SBOMID: sbomID, Analyzer: ref, Trigger: trigger}
	claimed, err := s.store.ClaimSBOMAnalysis(ctx, rec, s.cfg.StaleAfter)
	if err != nil || !claimed {
		return false, err
	}
	cur, err := s.store.GetSBOMAnalysis(ctx, tenantID, sbomID, ref) // for the time of the claim, by the database's clock
	if err == nil {
		err = s.enqueuer.EnqueueAnalysis(ctx, jobs.AnalyzeSBOMArgs{
			TenantID: tenantID, SBOMID: sbomID, AnalyzerKind: ref.Kind, AnalyzerScope: ref.Scope, AnalyzerNamespace: ref.Namespace, AnalyzerName: ref.Name, Trigger: string(trigger),
			ClaimedAt: cur.CreatedAt,
		})
	}
	if err != nil {
		// The claim must not hold the SBOM for an hour for a job that was never queued.
		rec.State, rec.Error, rec.Trigger = domain.AnalysisFailed, "could not be queued: "+err.Error(), trigger
		now := s.now()
		rec.FinishedAt = &now
		if serr := s.store.SaveSBOMAnalysis(ctx, rec); serr != nil {
			s.log.Warn("analysis: releasing a claim that could not be queued failed", "error", serr)
		}
		return false, fmt.Errorf("queueing the analysis by %s: %w", ref.Name, err)
	}
	return true, nil
}

// Sweep queues the analyses that are due, the way Dependency-Track's scheduled task does: it asks, oldest first, for the newest SBOMs that an analyzer has
// not analysed within its time, never more than MaxInFlight at once across tenants. It returns how many it queued.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	inflight, err := s.store.CountAnalysesInFlight(ctx, s.cfg.StaleAfter)
	if err != nil {
		return 0, err
	}
	budget := s.cfg.MaxInFlight - inflight
	if budget <= 0 {
		return 0, nil
	}
	tenants, err := s.store.ListTenantIDs(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	loaded := s.advisoriesSince(ctx)
	queued := 0
	for _, tenantID := range tenants {
		all, err := s.analyzers(ctx, tenantID)
		if err != nil {
			s.log.Warn("analysis sweep: listing the analyzers failed", "tenant", tenantID, "error", err)
			schedule.FailFor(ctx, tenantID, err)
			continue
		}
		for _, e := range usable(all) {
			if budget <= 0 {
				return queued, nil
			}
			before := s.completedBefore(e, now)
			if e.sbom != nil && loaded.After(before) {
				before = loaded
			}
			due, err := s.store.ListDueSBOMs(ctx, tenantID, e.ref, before, now.Add(-s.cfg.FailedRetryAfter), s.cfg.StaleAfter, budget)
			if err != nil {
				s.log.Warn("analysis sweep: finding the SBOMs that are due failed", "tenant", tenantID, "analyzer", e.ref.Name, "error", err)
				schedule.FailFor(ctx, tenantID, err)
				continue
			}
			for _, id := range due {
				ok, err := s.enqueueOne(ctx, tenantID, id, e.ref, domain.TriggerScheduled)
				if err != nil {
					s.log.Warn("analysis sweep: queueing failed", "tenant", tenantID, "analyzer", e.ref.Name, "error", err)
					schedule.FailFor(ctx, tenantID, err)
					break
				}
				if ok {
					queued++
					budget--
				}
			}
		}
		n := s.sweepPolicies(ctx, tenantID, now, budget)
		queued += n
		budget -= n
	}
	return queued, nil
}

// advisoriesSince is when the matcher last got advisories of a kind it did not have: the first ones (D257), or those of an
// ecosystem that was added (D259). Zero when that is not known. An analysis that ended before then did not compare with them, so
// it is due at once and not a day later.
func (s *Service) advisoriesSince(ctx context.Context) time.Time {
	fs, ok := s.store.(interface {
		FeedFirstSync(ctx context.Context, feed string) (*time.Time, error)
		ListFeedStates(ctx context.Context) ([]domain.FeedState, error)
	})
	if !ok {
		return time.Time{}
	}
	var since time.Time
	if at, err := fs.FeedFirstSync(ctx, enrich.SourceOSV); err == nil && at != nil {
		since = *at
	}
	if states, err := fs.ListFeedStates(ctx); err == nil {
		for _, st := range states {
			if st.Feed != enrich.SourceOSV {
				continue
			}
			if _, added := enrich.OSVProgress(st.Cursor); added.After(since) {
				since = added
			}
		}
	}
	return since
}

// completedBefore is the time before which a completed analysis is due again. An analyzer with a schedule is due when the schedule has fired
// since; any other, when the analysis is older than MaxAge. A schedule was read when the resource was accepted, so it parses.
func (s *Service) completedBefore(e entry, now time.Time) time.Time {
	if e.sbom != nil && e.sbom.Schedule != "" {
		if sched, err := cron.Parse(e.sbom.Schedule); err == nil {
			if prev := sched.Prev(now); !prev.IsZero() {
				return prev
			}
			return now.Add(-s.cfg.MaxAge)
		}
	}
	return now.Add(-s.cfg.MaxAge)
}

// Run is one analysis: the body of the River job. attempt starts at 1.
func (s *Service) Run(ctx context.Context, args jobs.AnalyzeSBOMArgs, attempt, maxAttempts int) error {
	ref := args.Ref()
	if ref.Kind == domain.AnalyzerKindPolicy {
		return s.runPolicy(ctx, args, attempt, maxAttempts)
	}
	rec := domain.SBOMAnalysis{TenantID: args.TenantID, SBOMID: args.SBOMID, Analyzer: ref, Trigger: domain.AnalysisTrigger(args.Trigger), Attempts: attempt}
	settle := func(state domain.AnalysisState, why string) error {
		now := s.now()
		rec.State, rec.Error, rec.FinishedAt = state, why, &now
		saved, err := s.saveOwn(ctx, rec, args)
		if err != nil {
			return err
		}
		if !saved {
			s.log.Warn("analysis: skipping settle because the analysis belongs to another job", "sbom", args.SBOMID, "analyzer", ref.Name)
		}
		return nil
	}

	all, err := s.analyzers(ctx, args.TenantID)
	if err != nil {
		return s.failedPreStart(ctx, rec, args, attempt, maxAttempts, "analyzer", err) // the store is down: try again, record on final attempt
	}
	var found *entry
	for i := range all {
		if all[i].ref == ref {
			found = &all[i]
		}
	}
	switch {
	case found == nil:
		return settle(domain.AnalysisCancelled, "the analyzer no longer exists")
	case found.problem != "":
		return settle(domain.AnalysisNotApplicable, "the analyzer's resource was refused: "+found.problem)
	case !found.enabled:
		return settle(domain.AnalysisNotApplicable, "the analyzer is switched off")
	}

	sbom, comps, src, moot, err := s.subject(ctx, args)
	if err != nil {
		return s.failedPreStart(ctx, rec, args, attempt, maxAttempts, "analyzer", err)
	}
	if moot != "" {
		return settle(domain.AnalysisCancelled, moot)
	}

	started := s.now().Truncate(time.Microsecond)
	rec.State, rec.StartedAt, rec.Components, rec.Error, rec.FinishedAt = domain.AnalysisRunning, &started, len(comps), "", nil
	saved, err := s.saveOwn(ctx, rec, args)
	if err != nil {
		return err
	}
	if !saved {
		s.log.Warn("analysis: skipping run because the analysis belongs to another job", "sbom", args.SBOMID, "analyzer", ref.Name)
		return nil
	}

	// An internal package is never sent outside the cluster (docs/54 W7, D160). Whether a component is internal is decided
	// here, from the tenant's list as it is now, so a pattern added a minute ago already holds. When the list cannot be
	// read, the external analyzer is not called: sending everything would be the one wrong answer.
	internalSkipped := 0
	if found.external != nil {
		patterns, err := s.store.TenantInternalPackages(ctx, args.TenantID)
		if err != nil {
			return s.failed(ctx, rec, args, attempt, maxAttempts, started, "analyzer", fmt.Errorf("reading the tenant's internal packages: %w", err))
		}
		comps, internalSkipped = external(comps, domain.NewInternalMatcher(patterns))
	}

	findings, cmpReport, callErr := s.call(ctx, *found, sbom, comps)
	if callErr != nil {
		return s.failed(ctx, rec, args, attempt, maxAttempts, started, "analyzer", callErr)
	}
	rec.Findings = len(findings)

	// Fence against a stale worker whose claim was freed and re-claimed while calling the analyzer.
	// Note: s.merge runs in its own transaction, so this fail-closed check narrows the window and saveFenced protects final state.
	owned, oerr := s.checkRunningOwner(ctx, args.TenantID, args.SBOMID, ref, started)
	if oerr != nil {
		return s.failed(ctx, rec, args, attempt, maxAttempts, started, "merge", oerr)
	}
	if !owned {
		s.log.Warn("analysis: skipping merge because claim was replaced by a newer attempt", "sbom", args.SBOMID, "analyzer", ref.Name)
		return nil
	}

	res, run, mergeErr := s.merge(ctx, src, sbom, ref, findings, false)
	if mergeErr != nil {
		return s.failed(ctx, rec, args, attempt, maxAttempts, started, "merge", mergeErr)
	}
	rec.Created, rec.Closed = res.Stats.Created, res.Stats.Closed
	finished := s.now()
	rec.State, rec.FinishedAt = domain.AnalysisCompleted, &finished
	ctx, cancel := detached(ctx) // the findings are merged: a deadline that passes now must not leave the row running
	defer cancel()
	saved, err = s.saveFenced(ctx, rec, started)
	if err != nil {
		return err
	}
	if !saved {
		s.log.Warn("analysis: skipping completion write because claim was replaced by a newer attempt", "sbom", args.SBOMID, "analyzer", ref.Name)
		return nil
	}
	msg := fmt.Sprintf("Analysed %d components: %d %s, %d new, %d no longer reported", rec.Components, rec.Findings, plural(rec.Findings, "finding", "findings"), rec.Created, rec.Closed)
	detail := map[string]string{
		"sbom": args.SBOMID.String(), "trigger": args.Trigger, "components": fmt.Sprint(rec.Components), "findings": fmt.Sprint(rec.Findings),
		"created": fmt.Sprint(rec.Created), "closed": fmt.Sprint(rec.Closed), "run": run.ID.String(), "attempt": fmt.Sprintf("%d of %d", attempt, maxAttempts),
	}
	if found.external != nil {
		detail["internal_skipped"] = fmt.Sprint(internalSkipped)
		if internalSkipped > 0 {
			msg += fmt.Sprintf("; %d internal %s not sent", internalSkipped, plural(internalSkipped, "package was", "packages were"))
		}
	}
	if res.Reason == "close_held" {
		msg += "; a close of findings is held for confirmation"
		detail["close_held"] = "true"
	}
	if cmpReport != nil && cmpReport.Mode != matcher.CompareLegacy {
		// What the per-ecosystem comparator would have decided, or could not read (docs/54 W1): the evidence for the switch.
		detail["version_comparison"] = string(cmpReport.Mode)
		detail["version_compared"] = fmt.Sprint(cmpReport.Compared)
		detail["version_disagreements"] = fmt.Sprint(cmpReport.Disagreements)
		detail["version_not_compared"] = fmt.Sprint(cmpReport.NotCompared)
		telemetry.RecordVersionComparison(ctx, string(cmpReport.Mode), cmpReport.Compared, cmpReport.Disagreements, cmpReport.NotCompared)
		if cmpReport.Disagreements > 0 || cmpReport.NotCompared > 0 {
			if b, err := json.Marshal(cmpReport.Samples); err == nil {
				detail["version_samples"] = string(b)
			}
			s.log.Info("analysis: version comparison differences", "mode", cmpReport.Mode, "sbom", args.SBOMID,
				"compared", cmpReport.Compared, "disagreements", cmpReport.Disagreements, "not_compared", cmpReport.NotCompared)
		}
	}
	s.event(ctx, args.TenantID, ref, "succeeded", msg, detail, finished.Sub(started), "")
	return nil
}

// subject loads what an analysis is about: the SBOM, its components and the ingest run that stored it. moot says why there is nothing to do.
func (s *Service) subject(ctx context.Context, args jobs.AnalyzeSBOMArgs) (sbom *domain.SBOM, comps []domain.SBOMComponent, src *domain.IngestRun, moot string, err error) {
	sbom, comps, err = s.store.GetSBOMByID(ctx, args.TenantID, args.SBOMID)
	if err != nil {
		if isNotFound(err) {
			return nil, nil, nil, "the SBOM no longer exists", nil
		}
		return nil, nil, nil, "", err
	}
	// Only the newest SBOM of an asset and track is analysed: the findings of an older one would reopen what the newer one dropped.
	newest, err := s.store.LatestSBOMs(ctx, args.TenantID, &sbom.AssetID)
	if err != nil {
		return nil, nil, nil, "", err
	}
	for _, b := range newest {
		if b.Track == sbom.Track && b.ID != sbom.ID {
			return nil, nil, nil, "a newer SBOM of the same application replaced it", nil
		}
	}
	src, err = s.sourceRun(ctx, sbom)
	if err != nil {
		if isNotFound(err) || errors.Is(err, errNoSourceRun) {
			return nil, nil, nil, "the upload that stored this SBOM is no longer recorded, so its findings have nowhere to go", nil
		}
		return nil, nil, nil, "", err
	}
	return sbom, comps, src, "", nil
}

var errNoSourceRun = errors.New("the SBOM has no ingest run")

// sourceRun is the ingest run that stored the SBOM: where the findings of its analysis belong (source, application, context).
func (s *Service) sourceRun(ctx context.Context, sbom *domain.SBOM) (*domain.IngestRun, error) {
	if sbom.IngestRunID == uuid.Nil {
		return nil, errNoSourceRun
	}
	return s.store.GetIngestRun(ctx, sbom.TenantID, sbom.IngestRunID)
}

// failedPreStart records a pre-start setup failure (e.g. loading analyzers or the SBOM subject)
// using claim ownership (saveOwn) when the final retry is exhausted so the analysis row does not stay pending (04-039).
func (s *Service) failedPreStart(ctx context.Context, rec domain.SBOMAnalysis, args jobs.AnalyzeSBOMArgs, attempt, maxAttempts int, stage string, cause error) error {
	if attempt < maxAttempts {
		return cause
	}
	ctx, cancel := detached(ctx)
	defer cancel()
	finished := s.now()
	rec.State, rec.Error, rec.FinishedAt = domain.AnalysisFailed, cause.Error(), &finished
	saved, err := s.saveOwn(ctx, rec, args)
	if err != nil {
		s.log.Warn("analysis: recording pre-start failure failed", "error", err)
		return cause
	}
	if !saved {
		s.log.Warn("analysis: skipping pre-start failure write because claim belongs to another job", "sbom", args.SBOMID, "analyzer", args.Ref().Name)
		return cause
	}
	msg := fmt.Sprintf("Failed to prepare %s on attempt %d of %d: %s. It will not be retried; its findings are kept as they were", stage, attempt, maxAttempts, cause)
	s.event(ctx, args.TenantID, args.Ref(), "failed", msg, map[string]string{
		"sbom": args.SBOMID.String(), "trigger": args.Trigger, "stage": stage, "state": string(domain.AnalysisFailed), "attempt": fmt.Sprintf("%d of %d", attempt, maxAttempts),
	}, 0, "")
	return cause
}

// failed records a failure and returns it for the job to retry. Nothing is closed. When it is the last attempt the tenant is told.
func (s *Service) failed(ctx context.Context, rec domain.SBOMAnalysis, args jobs.AnalyzeSBOMArgs, attempt, maxAttempts int, started time.Time, stage string, cause error) error {
	// The cause may be the end of ctx itself: the job's deadline, or a server that stops. The failure is written all the same.
	ctx, cancel := detached(ctx)
	defer cancel()
	state := domain.AnalysisFailed
	if errors.Is(cause, context.DeadlineExceeded) || status.Code(cause) == codes.DeadlineExceeded {
		state = domain.AnalysisTimedOut
	}
	finished := s.now()
	last := attempt >= maxAttempts
	rec.State, rec.Error, rec.FinishedAt = state, cause.Error(), &finished
	if !last {
		// River retries this job after a backoff. Until then the row stays claimed (pending, with the error), so a person or the
		// sweep cannot claim it again and run a second merge of the same SBOM and analyzer beside the retry (docs/51 step 2.3).
		// A worker that dies leaves it as it is: the next attempt of the same job takes it over, and when there is none the sweep
		// does after StaleAfter.
		rec.State, rec.FinishedAt = domain.AnalysisPending, nil
	}
	saved, err := s.saveFenced(ctx, rec, started)
	if err != nil {
		s.log.Warn("analysis: recording a failure failed", "error", err)
	} else if !saved {
		s.log.Warn("analysis: skipping failure write because claim was replaced by a newer attempt", "sbom", args.SBOMID, "analyzer", args.Ref().Name)
		return cause
	}
	msg := fmt.Sprintf("%s failed on attempt %d of %d: %s", map[string]string{"analyzer": "The analyzer", "merge": "Merging its findings", "policy": "Evaluating the policy"}[stage], attempt, maxAttempts, cause)
	if state == domain.AnalysisTimedOut {
		msg = fmt.Sprintf("The analyzer did not answer in time on attempt %d of %d: %s", attempt, maxAttempts, cause)
	}
	if last {
		msg += ". It will not be retried; its findings are kept as they were"
	} else {
		msg += ". It will be retried; its findings are kept as they were"
	}
	s.event(ctx, args.TenantID, args.Ref(), "failed", msg, map[string]string{
		"sbom": args.SBOMID.String(), "trigger": args.Trigger, "stage": stage, "state": string(state), "attempt": fmt.Sprintf("%d of %d", attempt, maxAttempts),
	}, finished.Sub(started), "")
	if last {
		s.notifyFailure(ctx, args, cause)
	}
	return cause
}

// recordTimeout bounds the writes that record how an attempt ended.
const recordTimeout = 15 * time.Second

// detached is a context for recording how an attempt ended: it outlives ctx, but not for long.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
}

// saveOwn writes the state of an analysis this job may write: one that still belongs to the claim the job was queued for. It
// reports false when a newer claim replaced that one, or the SBOM is gone. A job queued before jobs carried their claim is held to
// the weaker rule it was queued under: its first attempt leaves a running analysis alone, and a later one takes over what the
// first left.
func (s *Service) saveOwn(ctx context.Context, rec domain.SBOMAnalysis, args jobs.AnalyzeSBOMArgs) (bool, error) {
	fs, ok := s.store.(interface {
		SaveSBOMAnalysisOfClaim(ctx context.Context, a domain.SBOMAnalysis, claimedAt time.Time) (bool, error)
		SaveSBOMAnalysisIfNotRunning(ctx context.Context, a domain.SBOMAnalysis) (bool, error)
	})
	switch {
	case ok && !args.ClaimedAt.IsZero():
		return fs.SaveSBOMAnalysisOfClaim(ctx, rec, args.ClaimedAt)
	case ok && rec.Attempts <= 1:
		return fs.SaveSBOMAnalysisIfNotRunning(ctx, rec)
	}
	return true, s.store.SaveSBOMAnalysis(ctx, rec)
}

func (s *Service) saveFenced(ctx context.Context, rec domain.SBOMAnalysis, started time.Time) (bool, error) {
	if fs, ok := s.store.(interface {
		SaveSBOMAnalysisIfStartedAt(ctx context.Context, a domain.SBOMAnalysis, expectedStartedAt time.Time) (bool, error)
	}); ok {
		return fs.SaveSBOMAnalysisIfStartedAt(ctx, rec, started)
	}
	return true, s.store.SaveSBOMAnalysis(ctx, rec)
}

// checkRunningOwner verifies this worker still owns the running claim (failing closed on store errors).
func (s *Service) checkRunningOwner(ctx context.Context, tenantID, sbomID uuid.UUID, ref domain.AnalyzerRef, started time.Time) (bool, error) {
	cur, err := s.store.GetSBOMAnalysis(ctx, tenantID, sbomID, ref)
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("checking analysis claim: %w", err)
	}
	if cur == nil || cur.State != domain.AnalysisRunning || cur.StartedAt == nil || !cur.StartedAt.Equal(started) {
		return false, nil
	}
	return true, nil
}

func (s *Service) event(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, outcome, msg string, detail map[string]string, took time.Duration, actor string) {
	err := s.store.RecordAnalyzerEvent(ctx, tenantID, domain.AnalyzerEvent{
		ID: domain.NewID(), Kind: ref.Kind, Scope: ref.Scope, Namespace: ref.Namespace, Name: ref.Name, Event: "analysis", Outcome: outcome,
		Message: msg, Detail: detail, Duration: took, Actor: actor, CreatedAt: s.now(),
	})
	if err != nil {
		s.log.Warn("analysis: recording an event failed", "analyzer", ref.Name, "error", err)
	}
}

// notifyFailure tells the tenant that an analyzer gave up on an SBOM (Dependency-Track's ANALYZER_ERROR).
func (s *Service) notifyFailure(ctx context.Context, args jobs.AnalyzeSBOMArgs, cause error) {
	n, ok := s.store.(interface {
		CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
	})
	if !ok {
		return
	}
	title, body, link := fmt.Sprintf("Analyzer %s failed on an SBOM", args.AnalyzerName),
		fmt.Sprintf("It was tried %d times and gave up: %s. Its findings were kept. Test it on the Analyzers tab.", jobs.AnalysisMaxAttempts, cause), "/ingestion"
	if args.AnalyzerKind == domain.AnalyzerKindPolicy {
		title, body, link = fmt.Sprintf("Component policy %s could not be evaluated", args.Ref().Key()), fmt.Sprintf("%s. Its findings were kept as they were.", cause), "/policies"
	}
	err := n.CreateNotification(ctx, args.TenantID, &domain.Notification{
		ID: domain.NewID(), TenantID: args.TenantID, Kind: domain.NotifyAnalyzerError,
		Title: title, Body: body, Link: link,
		CreatedAt: s.now(),
	})
	if err != nil {
		s.log.Warn("analysis: creating the notification failed", "error", err)
	}
}

// call asks the analyzer for the findings of the components. For the built-in matcher it also says how the version comparison went
// (docs/54 W1): nil for a service.
func (s *Service) call(ctx context.Context, e entry, sbom *domain.SBOM, comps []domain.SBOMComponent) ([]domain.RawFinding, *matcher.Report, error) {
	if e.sbom != nil {
		if s.advisories == nil {
			return nil, nil, errors.New("this server has no advisory data to match against")
		}
		findings, report, err := matcher.New(s.advisories).MatchComponentsReport(ctx, comps, matcher.Options{DirectOnly: e.sbom.Rules.MatchDirectOnly, Comparison: s.cfg.VersionComparison})
		return findings, &report, err
	}
	spec := e.external
	target := spec.Target(e.object.Namespace)
	cl, err := s.dial(target, spec.UseTLS())
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = cl.Close() }()
	cctx, cancel := context.WithTimeout(ctx, spec.Timeout())
	defer cancel()
	found, err := cl.Analyze(cctx, sbom.ID.String(), sbom.AssetID.String(), comps, nil)
	if err != nil {
		return nil, nil, err
	}
	return attach(found, comps), nil, nil
}

// external returns the components that may be sent to an analyzer outside the cluster, and how many internal ones were
// kept back.
func external(comps []domain.SBOMComponent, m domain.InternalMatcher) ([]domain.SBOMComponent, int) {
	if m.Empty() {
		return comps, 0
	}
	out := make([]domain.SBOMComponent, 0, len(comps))
	for _, c := range comps {
		if !m.Internal(c) {
			out = append(out, c)
		}
	}
	return out, len(comps) - len(out)
}

// attach fills in the package of each finding from the component it names. An analyzer answers with the reference it was given; the
// finding needs the package's purl, name and installed version, which are what tell two findings of one vulnerability apart.
func attach(found []domain.RawFinding, comps []domain.SBOMComponent) []domain.RawFinding {
	byRef := make(map[string]domain.SBOMComponent, len(comps))
	byPurl := make(map[string]domain.SBOMComponent, len(comps))
	for _, c := range comps {
		if c.Ref != "" {
			byRef[c.Ref] = c
		}
		if c.Purl != "" {
			byPurl[c.Purl] = c
		}
	}
	for i := range found {
		pkg := found[i].Location.Package
		if pkg == nil {
			continue
		}
		c, ok := byRef[pkg.Purl]
		if !ok {
			c, ok = byPurl[pkg.Purl]
		}
		if !ok {
			continue
		}
		pkg.Purl, pkg.PurlBase, pkg.ComponentName, pkg.InstalledVersion = c.Purl, c.PurlBase, c.Name, c.Version
		if pkg.PurlBase == "" && pkg.Purl != "" {
			if _, base, err := normalize.CanonicalPURL(pkg.Purl); err == nil {
				pkg.PurlBase = base
			}
		}
	}
	return found
}

// merge turns the answer into an ingest run and merges it. The analyzer is the scanner, so the close that follows reaches only what this
// analyzer reported before.
func (s *Service) merge(ctx context.Context, src *domain.IngestRun, sbom *domain.SBOM, ref domain.AnalyzerRef, found []domain.RawFinding, noMassHold bool) (ingest.Result, *domain.IngestRun, error) {
	now := s.now()
	family := ref.Family()
	run := &domain.IngestRun{
		ID: domain.NewID(), TenantID: sbom.TenantID, ScanSourceID: src.ScanSourceID, ApplicationID: src.ApplicationID, AssetID: sbom.AssetID, Track: sbom.Track,
		ScannerFamily: family, Format: "sbom-analysis", Context: src.Context, Status: domain.RunMerging, ScanStarted: now, ScanFinished: now, CreatedAt: now,
	}
	if err := s.store.CreateIngestRun(ctx, run); err != nil {
		return ingest.Result{}, run, err
	}
	res, err := s.merger.Process(ctx, ingest.ProcessParams{
		Run: run, Parser: findingsParser{family: family, findings: found}, ScannerOverride: family, ScanFinished: now, NoMassHold: noMassHold,
		Open: func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("")), nil },
	})
	if err != nil {
		s.merger.Finish(ctx, run, domain.RunFailed, err.Error())
		return res, run, err
	}
	run.Stats = res.Stats
	s.merger.Finish(ctx, run, res.Status, res.Reason)
	return res, run, nil
}

// findingsParser hands the merge the findings an analyzer returned, as if they had been read from a report.
type findingsParser struct {
	family   string
	findings []domain.RawFinding
}

func (p findingsParser) Descriptor() integrations.Descriptor {
	return integrations.Descriptor{ID: p.family, Name: p.family, Version: "1", Description: "findings returned by an analyzer"}
}

func (findingsParser) Detect([]byte, string, string) int { return 0 }

func (p findingsParser) Parse(context.Context, io.Reader, domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		for _, f := range p.findings {
			if !yield(f, nil) {
				return
			}
		}
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }
