package analysis_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analysis"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

// brokenSaves is the memory store with a database that is away while an attempt ends, and that, like a real one, refuses a
// context that is over.
type brokenSaves struct {
	*ingest.MemoryStore
	away bool
}

func (b *brokenSaves) SaveSBOMAnalysisIfStartedAt(ctx context.Context, a domain.SBOMAnalysis, at time.Time) (bool, error) {
	if b.away {
		return false, errors.New("the database is away")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return b.MemoryStore.SaveSBOMAnalysisIfStartedAt(ctx, a, at)
}

func (b *brokenSaves) RecordAnalyzerEvent(ctx context.Context, tenantID uuid.UUID, ev domain.AnalyzerEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.MemoryStore.RecordAnalyzerEvent(ctx, tenantID, ev)
}

// onStore serves e from st, with the analyzers e has.
func (e *env) onStore(st *brokenSaves, dial func(name string) *fake) {
	e.svc = analysis.New(st, ingest.NewProcessor(st, nil, objectstore.NewMemory(), nil), e.q, st, analysis.Config{}, nil)
	e.svc.SetClock(func() time.Time { return e.now })
	e.svc.SetDialer(func(string, bool) (analysis.ExternalAnalyzer, error) { return dial("sonatype"), nil })
}

// queued asks for the analysis as a person does and returns the job that went to the queue.
func (e *env) queued(ref domain.AnalyzerRef) jobs.AnalyzeSBOMArgs {
	e.t.Helper()
	before := len(e.q.jobs)
	ok, err := e.svc.Retry(e.ctx, e.tenant, e.sbom.ID, ref)
	if err != nil || !ok || len(e.q.jobs) != before+1 {
		e.t.Fatalf("queueing: %v %v (%d jobs)", ok, err, len(e.q.jobs))
	}
	return e.q.jobs[before]
}

// leftRunning is what a worker that was killed leaves: the row says running, with the claim's own creation time.
func (e *env) leftRunning(ref domain.AnalyzerRef, attempt int) time.Time {
	e.t.Helper()
	at := e.now.Add(-time.Minute).Truncate(time.Microsecond)
	if err := e.st.SaveSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, State: domain.AnalysisRunning,
		Trigger: domain.TriggerManual, Attempts: attempt, StartedAt: &at}); err != nil {
		e.t.Fatal(err)
	}
	return at
}

func TestTheJobCarriesItsClaim(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ref := e.analyzer("sonatype", spec("sonatype"))
	job := e.queued(ref)
	if job.ClaimedAt.IsZero() || !job.ClaimedAt.Equal(e.state(ref).CreatedAt) {
		t.Fatalf("claimed at %v, the row was created at %v", job.ClaimedAt, e.state(ref).CreatedAt)
	}
}

// A server that is killed in the middle of an analysis leaves the row running. The next attempt of the same job must do the work, not
// find the row "taken" and report success.
func TestAnAttemptAfterACrashTakesOverItsOwnAnalysis(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ref := e.analyzer("sonatype", spec("sonatype"))
	e.svcs["sonatype"].findings = finds("CVE-1")
	job := e.queued(ref)
	e.leftRunning(ref, 1)
	if err := e.svc.Run(e.ctx, job, 2, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if got := e.state(ref); got.State != domain.AnalysisCompleted || got.Attempts != 2 || e.svcs["sonatype"].calls != 1 {
		t.Fatalf("state %s after attempt %d, %d calls: want completed on attempt 2 with one call", got.State, got.Attempts, e.svcs["sonatype"].calls)
	}
	if st := e.states(ref.Family()); len(st) != 1 {
		t.Fatalf("findings: %v", st)
	}
}

// A job queued by the version before this one carries no claim. Its retry takes over as well; its first attempt still leaves a running
// analysis alone (TestAnalysis_InitialSaveSkipsWhenAlreadyRunning).
func TestAJobWithoutAClaimIsStillRetried(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ref := e.analyzer("sonatype", spec("sonatype"))
	job := e.queued(ref)
	job.ClaimedAt = time.Time{}
	e.leftRunning(ref, 1)
	if err := e.svc.Run(e.ctx, job, 2, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if got := e.state(ref); got.State != domain.AnalysisCompleted {
		t.Fatalf("state %s", got.State)
	}
}

// Whatever the row says, a job whose claim was given to a newer job has nothing left to do, on any attempt.
func TestAJobWhoseClaimWasReplacedDoesNothing(t *testing.T) {
	for _, attempt := range []int{1, 2, jobs.AnalysisMaxAttempts} {
		for _, state := range []domain.AnalysisState{domain.AnalysisPending, domain.AnalysisRunning, domain.AnalysisCompleted} {
			e := newEnv(t, analysis.Config{StaleAfter: time.Nanosecond})
			ref := e.analyzer("sonatype", spec("sonatype"))
			old := e.queued(ref)
			time.Sleep(time.Millisecond)
			e.queued(ref) // the row was stale, so somebody else claimed it
			at := e.now.Add(-time.Second)
			if err := e.st.SaveSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, State: state, StartedAt: &at, Findings: 7}); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.Run(e.ctx, old, attempt, jobs.AnalysisMaxAttempts); err != nil {
				t.Fatalf("attempt %d on %s: %v", attempt, state, err)
			}
			if got := e.state(ref); got.State != state || got.Findings != 7 || e.svcs["sonatype"].calls != 0 {
				t.Fatalf("attempt %d on %s: the old job wrote %s (%d findings) after %d calls", attempt, state, got.State, got.Findings, e.svcs["sonatype"].calls)
			}
		}
	}
}

// A job's deadline, and a server that stops, end the context before the failure is written. It has to be written all the same.
func TestAFailureIsRecordedAfterTheContextEnded(t *testing.T) {
	for name, tc := range map[string]struct {
		attempt int
		cause   error
		want    domain.AnalysisState
	}{
		"stopped, will be retried": {1, context.Canceled, domain.AnalysisPending},
		"deadline, last attempt":   {jobs.AnalysisMaxAttempts, context.DeadlineExceeded, domain.AnalysisTimedOut},
		"stopped, last attempt":    {jobs.AnalysisMaxAttempts, context.Canceled, domain.AnalysisFailed},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, analysis.Config{})
			ref := e.analyzer("sonatype", spec("sonatype"))
			ctx, cancel := context.WithCancel(e.ctx)
			defer cancel()
			e.svcs["sonatype"].err = tc.cause
			e.onStore(&brokenSaves{MemoryStore: e.st}, func(name string) *fake {
				cancel() // the call is under way when the context ends
				return e.svcs[name]
			})
			job := e.queued(ref)
			if err := e.svc.Run(ctx, job, tc.attempt, jobs.AnalysisMaxAttempts); !errors.Is(err, tc.cause) {
				t.Fatalf("Run: %v", err)
			}
			if got := e.state(ref); got.State != tc.want || got.Error == "" {
				t.Fatalf("state %s (%q), want %s", got.State, got.Error, tc.want)
			}
			if ev := e.lastEvent(ref); ev.Outcome != "failed" {
				t.Fatalf("event %+v", ev)
			}
		})
	}
}

// The findings are merged and then the deadline passes: the analysis is complete, and the row says so.
func TestACompletionIsRecordedAfterTheContextEnded(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ref := e.analyzer("sonatype", spec("sonatype"))
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	e.svcs["sonatype"].findings = finds("CVE-1")
	e.onStore(&brokenSaves{MemoryStore: e.st}, func(name string) *fake { // the memory store itself does not read the context
		cancel()
		return e.svcs[name]
	})
	job := e.queued(ref)
	if err := e.svc.Run(ctx, job, 1, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if got := e.state(ref); got.State != domain.AnalysisCompleted {
		t.Fatalf("state %s", got.State)
	}
	if ev := e.lastEvent(ref); ev.Outcome != "succeeded" {
		t.Fatalf("event %+v", ev)
	}
}

// The database is away when a failure has to be recorded: the row stays running. The next attempt does the work once it is back.
func TestAFailureThatCouldNotBeRecordedIsRetried(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ref := e.analyzer("sonatype", spec("sonatype"))
	st := &brokenSaves{MemoryStore: e.st, away: true}
	e.onStore(st, func(name string) *fake { return e.svcs[name] })
	e.svcs["sonatype"].err = errors.New("no answer")
	job := e.queued(ref)
	if err := e.svc.Run(e.ctx, job, 1, jobs.AnalysisMaxAttempts); err == nil {
		t.Fatal("the attempt failed and said it did not")
	}
	if got := e.state(ref); got.State != domain.AnalysisRunning {
		t.Fatalf("the test wants a row left running, not %s", got.State)
	}
	st.away, e.svcs["sonatype"].err = false, nil
	if err := e.svc.Run(e.ctx, job, 2, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if got := e.state(ref); got.State != domain.AnalysisCompleted {
		t.Fatalf("state %s", got.State)
	}
}

// When no attempt is left, the sweep is what finds an analysis that was left behind, and only once it is old enough.
func TestTheSweepPicksUpAnAnalysisLeftBehind(t *testing.T) {
	for _, state := range []domain.AnalysisState{domain.AnalysisPending, domain.AnalysisRunning} {
		t.Run(string(state), func(t *testing.T) {
			leave := func(e *env, ref domain.AnalyzerRef) {
				e.queued(ref)
				if err := e.st.SaveSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, State: state, Attempts: 5}); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Millisecond)
			}
			e := newEnv(t, analysis.Config{StaleAfter: time.Millisecond})
			ref := e.analyzer("sonatype", spec("sonatype"))
			leave(e, ref)
			if n, err := e.svc.Sweep(e.ctx); err != nil || n != 1 {
				t.Fatalf("the sweep queued %d: %v", n, err)
			}
			if err := e.svc.Run(e.ctx, e.q.jobs[1], 1, jobs.AnalysisMaxAttempts); err != nil {
				t.Fatal(err)
			}
			if got := e.state(ref); got.State != domain.AnalysisCompleted {
				t.Fatalf("state %s", got.State)
			}

			young := newEnv(t, analysis.Config{StaleAfter: time.Hour})
			ref = young.analyzer("sonatype", spec("sonatype"))
			leave(young, ref)
			if n, err := young.svc.Sweep(young.ctx); err != nil || n != 0 {
				t.Fatalf("the sweep queued %d beside an analysis in flight: %v", n, err)
			}
		})
	}
}

func TestPolicy_AnAttemptAfterACrashTakesOver(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", "component.direct")
	job := e.queued(ref)
	e.leftRunning(ref, 1)
	if err := e.svc.Run(e.ctx, job, 2, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if got := e.state(ref); got.State != domain.AnalysisCompleted || got.Attempts != 2 {
		t.Fatalf("state %s, attempt %d", got.State, got.Attempts)
	}
	e.want(ref, 1, 0)
}

func TestPolicy_AJobWhoseClaimWasReplacedDoesNothing(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", "component.direct")
	old := e.queued(ref)
	old.ClaimedAt = old.ClaimedAt.Add(-time.Hour) // the claim before the one that stands
	if err := e.svc.Run(e.ctx, old, 2, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if got := e.state(ref); got.State != domain.AnalysisPending {
		t.Fatalf("the old job wrote %s", got.State)
	}
	e.want(ref, 0, 0)
}
