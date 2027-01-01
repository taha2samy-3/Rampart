package query

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
)

// GateRequest is the body of POST /api/v1/gate (docs/05 section 9, D26).
type GateRequest struct {
	Source  string `json:"source"`
	Context struct {
		Commit      string `json:"commit,omitempty"`
		ImageDigest string `json:"imageDigest,omitempty"`
	} `json:"context"`
	Expect         []string `json:"expect"`                   // what the pipeline will upload: semgrep, trivy, sbom...
	Wait           bool     `json:"wait"`                     // wait for the declared runs to finish
	TimeoutSeconds int      `json:"timeoutSeconds,omitempty"` // default 300, at most 1800
	FailOn         string   `json:"failOn,omitempty"`         // severity at or above which a new finding blocks; default critical
}

// GateFinding is one finding that blocks the gate.
type GateFinding struct {
	ID       string `json:"id,omitempty"`
	Key      string `json:"key"`
	Severity string `json:"severity"`
	Title    string `json:"title,omitempty"`
	Path     string `json:"path,omitempty"`
	Run      string `json:"run"`
	// Policy is the automation policy that blocks it, with its reason, when the severity alone does not (D230).
	Policy string `json:"policy,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// GateResponse is the gate verdict.
type GateResponse struct {
	Pass     bool          `json:"pass"`
	Reasons  []string      `json:"reasons"`
	Summary  GateSummary   `json:"summary"`
	Blocking []GateFinding `json:"blocking,omitempty"`
	Runs     []string      `json:"runs"`
}

// GateSummary counts what the declared runs found against their baseline.
type GateSummary struct {
	New      int `json:"new"`
	Fixed    int `json:"fixed"`
	Existing int `json:"existing"`
}

func (a *API) handleGate(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	var req GateRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON request")
		return
	}
	if req.Context.Commit == "" && req.Context.ImageDigest == "" {
		problem(w, http.StatusBadRequest, "validation", "context.commit or context.imageDigest is required: it is how the gate finds the runs of this build")
		return
	}
	if len(req.Expect) == 0 {
		problem(w, http.StatusBadRequest, "validation", "expect is required: declare what the pipeline uploads (for example semgrep, trivy, sbom)")
		return
	}
	failOn := domain.Severity(strings.ToLower(req.FailOn))
	if failOn == "" {
		failOn = domain.SeverityCritical
	}
	if failOn.Rank() == 0 {
		problem(w, http.StatusBadRequest, "validation", "failOn must be critical, high, medium or low")
		return
	}
	var caller *auth.ContextUser
	if u, ok := auth.FromContext(r.Context()); ok && u != nil {
		caller = u
	} else if a.authn != nil {
		if u, uerr := a.authn.AuthenticateRequest(r); uerr == nil && u != nil {
			caller = u
		}
	}
	if caller != nil && caller.ScanSourceID != nil {
		boundID := *caller.ScanSourceID
		if strings.TrimSpace(req.Source) == "" {
			req.Source = boundID.String()
		} else {
			bound, berr := a.store.GetScanSource(r.Context(), tenantID, boundID)
			if berr != nil || bound == nil {
				problem(w, http.StatusForbidden, "forbidden", "Token scan source is not available")
				return
			}
			if !strings.EqualFold(strings.TrimSpace(req.Source), bound.Name) && strings.TrimSpace(req.Source) != bound.ID.String() {
				problem(w, http.StatusForbidden, "forbidden", "Token is bound to a different scan source")
				return
			}
			req.Source = bound.ID.String()
		}
	}
	source, err := a.store.EnsureScanSource(r.Context(), tenantID, req.Source)
	if err != nil {
		notFound(w, err, "Scan source not found")
		return
	}
	if caller != nil && caller.ScanSourceID != nil && source != *caller.ScanSourceID {
		problem(w, http.StatusForbidden, "forbidden", "Token is bound to a different scan source")
		return
	}
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	timeout = min(timeout, 30*time.Minute)

	deadline := time.Now().Add(timeout)
	var resp GateResponse
	var build gateBuild
	for {
		resp, build = a.evaluateGate(r.Context(), tenantID, source, req, failOn)
		settled := resp.final() && !build.unread // what could not be read now may be readable at the next look
		if !req.Wait || settled || time.Now().After(deadline) {
			if req.Wait && !settled {
				resp.Pass = false // D26: a timeout fails the gate
				resp.Reasons = append(resp.Reasons, "timeout")
			}
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	a.keepVerdict(r.Context(), tenantID, source, req, failOn, resp, build)
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, resp)
}

// final reports whether the verdict no longer depends on runs still in progress.
func (g GateResponse) final() bool {
	for _, r := range g.Reasons {
		if strings.HasPrefix(r, "waiting for ") {
			return false
		}
	}
	return true
}

// evaluateGate looks at the runs of the build once. A run that is not finished yet makes the verdict
// "waiting"; a failed run fails the gate with its reason (fail closed).
func (a *API) evaluateGate(ctx context.Context, tenantID, source uuid.UUID, req GateRequest, failOn domain.Severity) (GateResponse, gateBuild) {
	resp := GateResponse{Pass: true, Reasons: []string{}, Runs: []string{}}
	build := gateBuild{}
	runs, err := a.store.ListRunsForGate(ctx, tenantID, source, req.Context.Commit, req.Context.ImageDigest)
	if err != nil {
		slog.Error("gate: could not read the runs", "tenant", tenantID, "error", err)
		resp.Pass, resp.Reasons = false, append(resp.Reasons, "could not read the runs of this build")
		build.unread = true
		return resp, build
	}
	// The newest run of each expected input.
	sort.Slice(runs, func(i, j int) bool { return runs[i].CreatedAt.After(runs[j].CreatedAt) })
	for _, want := range req.Expect {
		var run *domain.IngestRun
		unread := false
		for _, r := range runs {
			match, err := a.runMatches(ctx, tenantID, r, want)
			if err != nil {
				// It may be the newest run of this input, so an older one must not answer for it.
				slog.Error("gate: could not read the scopes of a run", "run", r.ID, "tenant", tenantID, "error", err)
				unread = true
				break
			}
			if match {
				run = r
				break
			}
		}
		if run != nil {
			build.add(run)
		}
		switch {
		case unread:
			resp.Pass, build.unread = false, true
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("%s: could not read which scanners a run is of", want))
		case run == nil:
			resp.Pass = false
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("waiting for %s: no run uploaded yet", want))
		case !run.Status.IsTerminal():
			resp.Pass = false
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("waiting for %s: the run is %s", want, run.Status))
		case run.Status == domain.RunFailed, run.Status == domain.RunStale:
			resp.Pass, build.failed = false, true
			resp.Runs = append(resp.Runs, run.ID.String())
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("%s: the run %s (%s)", want, run.Status, run.Error))
		case run.Status == domain.RunCompletedWithErrors && run.Stats.RecordErrors > 0:
			resp.Pass, build.failed = false, true
			resp.Runs = append(resp.Runs, run.ID.String())
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("%s: %d record(s) could not be read", want, run.Stats.RecordErrors))
			if !a.gateRun(ctx, tenantID, run, failOn, &resp) { // what could be read is still worth saying
				build.unread = true
			}
		default:
			resp.Runs = append(resp.Runs, run.ID.String())
			if !a.gateRun(ctx, tenantID, run, failOn, &resp) {
				build.unread = true
			}
		}
	}
	if len(resp.Blocking) > 0 {
		resp.Pass = false
		type rule struct{ policy, reason string }
		severe, byRule, rules := 0, map[rule]int{}, []rule(nil)
		for _, b := range resp.Blocking {
			if domain.Severity(b.Severity).Rank() >= failOn.Rank() {
				severe++
			}
			if r := (rule{b.Policy, b.Reason}); r.policy != "" {
				if byRule[r]++; byRule[r] == 1 {
					rules = append(rules, r)
				}
			}
		}
		if severe > 0 {
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("%d new or reactivated finding(s) at %s or above", severe, failOn))
		}
		for _, r := range rules {
			resp.Reasons = append(resp.Reasons, fmt.Sprintf("%d new or reactivated finding(s) blocked by the policy %s: %s", byRule[r], r.policy, r.reason))
		}
	}
	if resp.Pass {
		resp.Reasons = append(resp.Reasons, "no new or reactivated finding at "+string(failOn)+" or above")
	}
	return resp, build
}

// runMatches says whether a run is the one the pipeline declared: by scanner family in its report, by the family or
// format it was uploaded as (with or without a `cluster:` prefix), or "sbom" for an SBOM format.
func (a *API) runMatches(ctx context.Context, tenantID uuid.UUID, r *domain.IngestRun, want string) (bool, error) {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false, nil
	}
	fmtLower := strings.ToLower(strings.TrimSpace(r.Format))
	if strings.EqualFold(r.ScannerFamily, want) || fmtLower == want ||
		strings.TrimPrefix(fmtLower, "cluster:") == want || strings.TrimPrefix(fmtLower, "cluster:sbom-") == want ||
		strings.TrimPrefix(fmtLower, "sbom-") == want {
		return true, nil
	}
	if want == "sbom" {
		return strings.Contains(fmtLower, "sbom"), nil
	}
	// A report can carry several scanner families (a SARIF file by Trivy): the run records which.
	fams, err := a.store.ListRunScopes(ctx, tenantID, r.ID)
	if err != nil {
		return false, err
	}
	for _, f := range fams {
		if strings.EqualFold(f, want) {
			return true, nil
		}
	}
	return false, nil
}

// gateRun adds one run's new and reactivated findings to the verdict. Both kinds of run store them as
// ingest_run_result rows: an ephemeral run against its baseline, a tracked run as what the merge created or reactivated.
// It is false when they could not be read.
func (a *API) gateRun(ctx context.Context, tenantID uuid.UUID, run *domain.IngestRun, failOn domain.Severity, resp *GateResponse) bool {
	results, err := a.store.ListRunResults(ctx, tenantID, run.ID)
	if err != nil { // not knowing what is new is not the same as nothing new: the gate stays closed (D265)
		slog.Error("gate: could not read the results of a run", "run", run.ID, "tenant", tenantID, "error", err)
		resp.Pass = false
		resp.Reasons = append(resp.Reasons, fmt.Sprintf("could not read the results of the run %s", run.ID))
		return false
	}
	if len(results) > 0 {
		runExisting := 0
		for _, res := range results {
			switch {
			case res.IsFixed:
				resp.Summary.Fixed++
			case res.IsNew:
				resp.Summary.New++
				if res.Severity.Rank() >= failOn.Rank() || res.GatePolicy != "" {
					resp.Blocking = append(resp.Blocking, GateFinding{Key: res.FindingKey, Title: res.Title, Severity: string(res.Severity), Path: res.Location.PrimaryPath(), Run: run.ID.String(), Policy: res.GatePolicy, Reason: res.GateReason})
				}
			default:
				runExisting++
			}
		}
		if run.Stats.Parsed > 0 && !isEphemeralRun(results) {
			runExisting = max(runExisting, run.Stats.Parsed-countNew(results))
		}
		resp.Summary.Existing += runExisting
		return true
	}
	// A run with no stored results has nothing new (a tracked run with only existing findings).
	resp.Summary.Existing += run.Stats.Parsed
	return true
}

func countNew(rs []*domain.IngestRunResult) int {
	n := 0
	for _, r := range rs {
		if r.IsNew {
			n++
		}
	}
	return n
}

// isEphemeralRun: ephemeral results also carry existing and fixed rows; a tracked run's carry new ones only.
func isEphemeralRun(rs []*domain.IngestRunResult) bool {
	for _, r := range rs {
		if r.IsFixed || !r.IsNew {
			return true
		}
	}
	return false
}
