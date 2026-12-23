package ingest_test

import (
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
)

func ptr[T any](v T) *T { return &v }

// listParser reads one finding per line: "rule severity [title]".
type listParser struct{}

func (listParser) Descriptor() integrations.Descriptor {
	return integrations.Descriptor{ID: "cluster:list", Name: "list", Kind: integrations.KindParser}
}
func (listParser) Detect([]byte, string, string) int { return 0 }
func (listParser) Parse(_ context.Context, r io.Reader, _ domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		data, _ := io.ReadAll(r)
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.SplitN(line, " ", 3)
			if len(f) < 2 {
				continue
			}
			title := f[0]
			if len(f) == 3 {
				title = f[2]
			}
			if !yield(domain.RawFinding{
				Category: domain.CategorySAST, RuleID: f[0], Title: title, ToolSeverity: f[1], Severity: domain.Severity(f[1]), ScannerFamily: "list",
				Location: domain.Location{Code: &domain.CodeLocation{FilePath: "src/" + f[0] + ".go", StartLine: 1}},
			}, nil) {
				return
			}
		}
	}
}

// policyEnv runs reports of one source on one asset.
type policyEnv struct {
	t     *testing.T
	st    *ingest.MemoryStore
	proc  *ingest.Processor
	base  domain.IngestRun
	clock time.Time
}

func newPolicyEnv(t *testing.T, p *domain.IngestionPolicy) *policyEnv {
	t.Helper()
	st := ingest.NewMemoryStore()
	e := &policyEnv{t: t, st: st, proc: ingest.NewProcessor(st, nil, nil, nil), clock: time.Now().UTC().Add(-time.Hour)}
	e.base = domain.IngestRun{TenantID: domain.NewID(), AssetID: domain.NewID(), ApplicationID: domain.NewID(), ScanSourceID: domain.NewID(), Track: "main"}
	if p != nil {
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		st.SetIngestionPolicy(e.base.TenantID, e.base.ScanSourceID, p)
	}
	return e
}

func (e *policyEnv) params(report string) ingest.ProcessParams {
	e.clock = e.clock.Add(time.Minute)
	run := e.base
	run.ID = domain.NewID()
	return ingest.ProcessParams{Run: &run, Parser: listParser{}, ScanFinished: e.clock, Open: openString(report)}
}

func (e *policyEnv) run(pp ingest.ProcessParams) domain.IngestStats {
	e.t.Helper()
	res, err := e.proc.Process(context.Background(), pp)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.Stats
}

func (e *policyEnv) finding(rule string) *domain.Finding {
	e.t.Helper()
	fs, err := e.st.ListFindings(context.Background(), e.base.TenantID)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == rule {
			return f
		}
	}
	return nil
}

func (e *policyEnv) want(rule string, state domain.FindingState, det domain.DetectionStatus) {
	e.t.Helper()
	f := e.finding(rule)
	if f == nil || f.State != state || f.Detection != det {
		e.t.Fatalf("%s: got %+v, want %s and %s", rule, f, state, det)
	}
}

func TestPolicy_MinimumSeverityCreatesNothingBelowIt(t *testing.T) {
	e := newPolicyEnv(t, &domain.IngestionPolicy{MinimumSeverity: "high"})
	st := e.run(e.params("a high\nb medium\nc critical"))
	if st.Parsed != 3 || st.Created != 2 || st.SkippedMinSeverity != 1 || e.finding("b") != nil {
		t.Fatalf("stats %+v, b = %+v", st, e.finding("b"))
	}
}

// D13: a finding that exists is refreshed by a record below the minimum. The record used to be dropped before the merge, so
// a token with min_sev closed, as fixed, what the scanner still reported.
func TestPolicy_BelowTheMinimumIsNotClosed(t *testing.T) {
	for _, from := range []string{"source", "token"} {
		t.Run(from, func(t *testing.T) {
			e := newPolicyEnv(t, nil)
			e.run(e.params("a high\nb low"))
			pp := e.params("a high\nb low\nc low")
			if from == "token" {
				pp.MinSeverity = domain.SeverityHigh
			} else {
				e.st.SetIngestionPolicy(e.base.TenantID, e.base.ScanSourceID, &domain.IngestionPolicy{MinimumSeverity: "high"})
			}
			st := e.run(pp)
			if st.Closed != 0 || st.Created != 0 || st.Untouched != 2 || st.SkippedMinSeverity != 1 {
				t.Fatalf("stats %+v", st)
			}
			e.want("b", domain.StateOpen, domain.DetectionPresent)
			// Gone from the report, it is closed like any other.
			pp = e.params("a high")
			pp.MinSeverity = domain.SeverityHigh
			if st := e.run(pp); st.Closed != 1 {
				t.Fatalf("stats %+v", st)
			}
			e.want("b", domain.StateFixed, domain.DetectionAbsent)
			// Back, and still below the minimum: it opens no work.
			pp = e.params("a high\nb low")
			pp.MinSeverity = domain.SeverityHigh
			if st := e.run(pp); st.Reactivated != 0 || st.SkippedMinSeverity != 1 {
				t.Fatalf("stats %+v", st)
			}
			if f := e.finding("b"); f.State != domain.StateFixed {
				t.Fatalf("b was reopened: %+v", f)
			}
		})
	}
}

func TestPolicy_ATokenCannotLoosenTheMinimum(t *testing.T) {
	e := newPolicyEnv(t, &domain.IngestionPolicy{MinimumSeverity: "high"})
	pp := e.params("a high\nb medium")
	pp.MinSeverity = domain.SeverityLow
	if st := e.run(pp); st.Created != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestPolicy_CloseOldFindingsFalseLeavesThemOpen(t *testing.T) {
	e := newPolicyEnv(t, &domain.IngestionPolicy{CloseOldFindings: ptr(false)})
	e.run(e.params("a high\nb high"))
	if st := e.run(e.params("a high")); st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
	e.want("b", domain.StateOpen, domain.DetectionAbsent)
	e.run(e.params("a high"))
	events, err := e.st.GetFindingEvents(context.Background(), e.base.TenantID, e.finding("b").ID)
	if err != nil {
		t.Fatal(err)
	}
	said := 0
	for _, ev := range events {
		if ev.Type == "no_longer_detected" {
			said++
		}
	}
	if said != 1 {
		t.Errorf("no_longer_detected is said once, not in every run: %d times", said)
	}
	// Reported again, it is present again.
	e.run(e.params("a high\nb high"))
	e.want("b", domain.StateOpen, domain.DetectionPresent)
	// The setting is removed: the next report without it closes it.
	e.st.SetIngestionPolicy(e.base.TenantID, e.base.ScanSourceID, nil)
	if st := e.run(e.params("a high")); st.Closed != 1 {
		t.Fatalf("stats %+v", st)
	}
	e.want("b", domain.StateFixed, domain.DetectionAbsent)
}

// More findings than the mass-close guard holds: nothing would close, so there is nothing to hold.
func TestPolicy_CloseOldFindingsFalseHoldsNothing(t *testing.T) {
	e := newPolicyEnv(t, &domain.IngestionPolicy{CloseOldFindings: ptr(false)})
	var b strings.Builder
	for i := range 30 {
		b.WriteString("r" + strings.Repeat("x", i+1) + " high\n")
	}
	e.run(e.params(b.String()))
	res, err := e.proc.Process(context.Background(), e.params(""))
	if err != nil || res.Status != domain.RunCompleted || res.Stats.Closed != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
}

// What one tool's source leaves open, another tool's report on the same asset does not close.
func TestPolicy_AnotherToolDoesNotCloseWhatWasLeftOpen(t *testing.T) {
	e := newPolicyEnv(t, &domain.IngestionPolicy{CloseOldFindings: ptr(false)})
	e.run(e.params("a high"))
	e.run(e.params(""))
	e.want("a", domain.StateOpen, domain.DetectionAbsent)
	other := e.params("z high")
	other.Run.ScanSourceID, other.ScannerOverride = domain.NewID(), "other"
	if st := e.run(other); st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
	e.want("a", domain.StateOpen, domain.DetectionAbsent)
}

func TestPolicy_DoNotReactivate(t *testing.T) {
	for _, keep := range []bool{false, true} {
		e := newPolicyEnv(t, &domain.IngestionPolicy{DoNotReactivate: &keep})
		e.run(e.params("a high"))
		e.run(e.params(""))
		e.want("a", domain.StateFixed, domain.DetectionAbsent)
		st := e.run(e.params("a high"))
		want, reactivated := domain.StateOpen, 1
		if keep {
			want, reactivated = domain.StateFixed, 0
		}
		if f := e.finding("a"); f.State != want || st.Reactivated != reactivated {
			t.Errorf("doNotReactivate %v: %s, %+v", keep, f.State, st)
		}
	}
}

func TestPolicy_FieldMerge(t *testing.T) {
	for merge, want := range map[string][2]string{"scanner": {"new", "low"}, "": {"new", "low"}, "keep": {"old", "high"}} {
		e := newPolicyEnv(t, &domain.IngestionPolicy{FieldMerge: merge})
		e.run(e.params("a high old"))
		e.run(e.params("a low new"))
		if f := e.finding("a"); f.Title != want[0] || string(f.Severity) != want[1] {
			t.Errorf("fieldMerge %q: %q %s, want %v", merge, f.Title, f.Severity, want)
		}
	}
}

// brokenPolicy cannot read the policy of a source.
type brokenPolicy struct{ *ingest.MemoryStore }

var errPolicy = errors.New("the database is away")

func (brokenPolicy) GetScanSourceIngestionPolicy(context.Context, uuid.UUID, uuid.UUID) (*domain.IngestionPolicy, error) {
	return nil, errPolicy
}

// The defaults are not a safe stand-in for a policy that cannot be read: they close findings. The run is tried again instead.
func TestPolicy_UnreadableStopsTheRun(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.run(e.params("a high"))
	proc := ingest.NewProcessor(brokenPolicy{e.st}, nil, nil, nil)
	if _, err := proc.Process(context.Background(), e.params("")); !errors.Is(err, errPolicy) {
		t.Fatalf("err = %v", err)
	}
	e.want("a", domain.StateOpen, domain.DetectionPresent)
	scope := ingest.CloseScope{TenantID: e.base.TenantID, ScanSourceID: e.base.ScanSourceID, ScannerFamily: "list", AssetID: e.base.AssetID, Track: "main"}
	eng := ingest.NewEngine(brokenPolicyTx{brokenPolicy{e.st}})
	if _, err := eng.CloseScopeStepWithGuard(context.Background(), scope, domain.NewID(), true); !errors.Is(err, errPolicy) {
		t.Fatalf("the close step: err = %v", err)
	}
	e.want("a", domain.StateOpen, domain.DetectionPresent)
}

// brokenPolicyTx keeps the broken policy inside a transaction too.
type brokenPolicyTx struct{ brokenPolicy }

func (b brokenPolicyTx) InTenantTx(_ context.Context, _ uuid.UUID, fn func(ingest.Store) error) error {
	return fn(b)
}

// --- D225: what a pull request is compared with ---

func (e *policyEnv) pull(report, repository string) domain.IngestStats {
	e.t.Helper()
	pp := e.params(report)
	pp.Run.Track, pp.Run.Context.Branch, pp.Run.Context.Repository = "refs/pull/7/merge", "refs/pull/7/merge", repository
	pp.IsEphemeral = true
	return e.run(pp)
}

func (e *policyEnv) onTrack(track, report string) {
	e.t.Helper()
	pp := e.params(report)
	pp.Run.Track = track
	e.run(pp)
}

func (e *policyEnv) repoApp(slug, branch string, asset uuid.UUID) *domain.Application {
	e.t.Helper()
	app := &domain.Application{ID: domain.NewID(), TenantID: e.base.TenantID, Slug: slug, Name: slug, Type: "repo", Repository: "github.com/acme/shop", Branch: branch}
	if err := e.st.CreateApplication(context.Background(), app); err != nil {
		e.t.Fatal(err)
	}
	if asset != uuid.Nil {
		if err := e.st.CreateAsset(context.Background(), &domain.Asset{ID: asset, TenantID: e.base.TenantID, Type: domain.AssetRepository, Key: ingest.NormalizeRepositoryURL("github.com/acme/shop") + "@" + branch}); err != nil {
			e.t.Fatal(err)
		}
	}
	return app
}

func TestBaseline_ARepositoryOnMaster(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.onTrack("master", "a high\nb high")
	if st := e.pull("a high\nc high", ""); st.Untouched != 1 || st.Created != 1 || st.Closed != 1 {
		t.Fatalf("a is on master, c is new, b is fixed: %+v", st)
	}
}

func TestBaseline_MainComesBeforeMaster(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.onTrack("master", "a high")
	e.onTrack("main", "b high")
	if st := e.pull("a high\nb high", ""); st.Untouched != 1 || st.Created != 1 {
		t.Fatalf("stats %+v", st)
	}
	// main is clean now, and still the baseline: what is only on master is new.
	e.onTrack("main", "")
	if st := e.pull("a high", ""); st.Created != 1 || st.Untouched != 0 {
		t.Fatalf("a clean main is not skipped: %+v", st)
	}
}

func TestBaseline_NothingScannedYetIsAllNew(t *testing.T) {
	e := newPolicyEnv(t, nil)
	if st := e.pull("a high", ""); st.Created != 1 || st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestBaseline_TrackedRefs(t *testing.T) {
	for name, c := range map[string]struct {
		refs  []string
		track string
	}{
		"the only branch":       {[]string{"develop", "release/*"}, "develop"},
		"main among them":       {[]string{"develop", "main"}, "main"},
		"a prefix alone":        {[]string{"release/*"}, "main"},
		"the second, scanned":   {[]string{"develop", "trunk"}, "trunk"},
		"everything is tracked": {[]string{"*"}, "master"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPolicyEnv(t, &domain.IngestionPolicy{TrackedRefs: c.refs})
			e.onTrack(c.track, "a high")
			if st := e.pull("a high", ""); st.Untouched != 1 || st.Created != 0 {
				t.Fatalf("compared with another branch than %s: %+v", c.track, st)
			}
		})
	}
}

func TestBaseline_MainIsFirstAmongTheTrackedRefs(t *testing.T) {
	e := newPolicyEnv(t, &domain.IngestionPolicy{TrackedRefs: []string{"develop", "main"}})
	e.onTrack("develop", "a high")
	e.onTrack("main", "b high")
	if st := e.pull("b high", ""); st.Untouched != 1 || st.Created != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// D140, D173: an application's own findings are on the asset repository@branch. A pull request is filed on the
// repository's asset, so it was compared with an asset that has none, and every finding was new.
func TestBaseline_TheApplicationOfTheRepository(t *testing.T) {
	e := newPolicyEnv(t, nil)
	branchAsset := domain.NewID()
	e.repoApp("shop", "develop", branchAsset)
	own := e.base.AssetID
	e.base.AssetID = branchAsset
	e.onTrack("develop", "a high\nb high")
	e.base.AssetID = own
	if st := e.pull("a high", "git@github.com:acme/shop.git"); st.Untouched != 1 || st.Created != 0 || st.Closed != 1 {
		t.Fatalf("stats %+v", st)
	}
	if st := e.pull("a high", "github.com/acme/other"); st.Created != 1 {
		t.Fatalf("another repository has another baseline: %+v", st)
	}
}

func TestBaseline_BetweenTwoApplicationsMainWins(t *testing.T) {
	e := newPolicyEnv(t, nil)
	lts, main := domain.NewID(), domain.NewID()
	e.repoApp("a-lts", "lts", lts)
	e.repoApp("shop", "main", main)
	own := e.base.AssetID
	e.base.AssetID = lts
	e.onTrack("lts", "a high")
	e.base.AssetID = main
	e.onTrack("main", "b high")
	e.base.AssetID = own
	if st := e.pull("b high", "github.com/acme/shop"); st.Untouched != 1 || st.Created != 0 || st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestBaseline_BetweenTwoOtherBranchesTheSmallerSlugWins(t *testing.T) {
	e := newPolicyEnv(t, nil)
	first, second := domain.NewID(), domain.NewID()
	e.repoApp("a-develop", "develop", first)
	e.repoApp("b-trunk", "trunk", second)
	own := e.base.AssetID
	e.base.AssetID = first
	e.onTrack("develop", "a high")
	e.base.AssetID = second
	e.onTrack("trunk", "b high")
	e.base.AssetID = own
	if st := e.pull("a high", "github.com/acme/shop"); st.Untouched != 1 || st.Created != 0 || st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestBaseline_AnApplicationNeverScanned(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.repoApp("shop", "main", uuid.Nil) // no asset yet
	if st := e.pull("a high", "github.com/acme/shop"); st.Created != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// A source bound to an application files every branch on the repository's asset (D140).
func TestBaseline_TheApplicationOfTheRun(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.base.ApplicationID = e.repoApp("shop", "trunk", uuid.Nil).ID
	e.onTrack("trunk", "a high")
	e.onTrack("main", "z high")
	if st := e.pull("a high", "github.com/acme/shop"); st.Untouched != 1 || st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Below the minimum, a finding of a pull request is not a result, and the baseline's is not called fixed.
func TestBaseline_BelowTheMinimumIsNotFixed(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.onTrack("main", "a high\nb low")
	e.st.SetIngestionPolicy(e.base.TenantID, e.base.ScanSourceID, &domain.IngestionPolicy{MinimumSeverity: "high"})
	if st := e.pull("a high\nb low\nc low", ""); st.Closed != 0 || st.Created != 0 || st.Untouched != 1 || st.SkippedMinSeverity != 2 {
		t.Fatalf("stats %+v", st)
	}
}
