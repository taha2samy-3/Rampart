package query

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/query/sqlbuilder"
	"rampart/internal/store"
)

// gateBuild is what the runs of a build say about it, and what went wrong with them. The pipeline is not told: it knows.
type gateBuild struct {
	apps                         []uuid.UUID
	repository, branch, pipeline string
	failed                       bool // a declared run failed
	unread                       bool // runs or results could not be read
}

func (b *gateBuild) add(run *domain.IngestRun) {
	if run.ApplicationID != uuid.Nil && !slices.Contains(b.apps, run.ApplicationID) {
		b.apps = append(b.apps, run.ApplicationID)
	}
	b.repository = firstNonEmpty(b.repository, run.Context.Repository)
	b.branch = firstNonEmpty(b.branch, run.Context.Branch)
	b.pipeline = firstNonEmpty(b.pipeline, run.Context.PipelineURL)
}

// gateOutcome names an answer; false for one that only says that the reports are not there yet. A finding that refuses
// the build comes first: it is what somebody has to act on, whatever else went wrong.
func gateOutcome(resp GateResponse, build gateBuild, waited bool) (domain.GateOutcome, bool) {
	if !resp.final() && !waited {
		return "", false
	}
	switch {
	case resp.Pass:
		return domain.GatePassed, true
	case len(resp.Blocking) > 0:
		return domain.GateBlocked, true
	case build.failed:
		return domain.GateRunFailed, true
	case build.unread:
		return domain.GateNotRead, true
	}
	return domain.GateTimedOut, true
}

// keepVerdict stores the answer (D266). A verdict that cannot be stored does not change what the pipeline is told.
func (a *API) keepVerdict(ctx context.Context, tenantID, source uuid.UUID, req GateRequest, failOn domain.Severity, resp GateResponse, build gateBuild) {
	st, ok := a.store.(store.GateVerdicts)
	if !ok {
		return
	}
	outcome, ok := gateOutcome(resp, build, req.Wait)
	if !ok {
		return
	}
	v := &domain.GateVerdict{
		TenantID: tenantID, ScanSourceID: source, Commit: req.Context.Commit, ImageDigest: req.Context.ImageDigest,
		Repository: build.repository, Branch: build.branch, PipelineURL: build.pipeline, ApplicationIDs: build.apps,
		Expected: req.Expect, FailOn: failOn, Outcome: outcome, Reasons: resp.Reasons,
		New: resp.Summary.New, Fixed: resp.Summary.Fixed, Existing: resp.Summary.Existing, BlockingCount: len(resp.Blocking),
	}
	for _, r := range resp.Runs {
		if id, err := uuid.Parse(r); err == nil && !slices.Contains(v.Runs, id) {
			v.Runs = append(v.Runs, id)
		}
	}
	for _, b := range resp.Blocking {
		run, _ := uuid.Parse(b.Run)
		v.Blocking = append(v.Blocking, domain.GateBlocking{Key: b.Key, Title: b.Title, Severity: domain.Severity(b.Severity), Path: b.Path,
			Run: run, Policy: b.Policy, Reason: b.Reason})
	}
	// The worst first: the stored list is cut.
	slices.SortStableFunc(v.Blocking, func(x, y domain.GateBlocking) int { return y.Severity.Rank() - x.Severity.Rank() })
	// The pipeline may hang up once it waited; what it was told is still worth keeping.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := st.RecordGateVerdict(ctx, v); err != nil {
		slog.Error("gate: the verdict was not stored", "tenant", tenantID, "outcome", outcome, "error", err)
	}
}

// GateVerdictsResponse is the payload for GET /api/v1/gate-verdicts.
type GateVerdictsResponse struct {
	Items      []domain.GateVerdict `json:"items"`
	NextCursor string               `json:"next_cursor,omitempty"`
}

// handleListGateVerdicts is GET /api/v1/gate-verdicts: what the CI gate answered, for every member (D266). As for the
// jobs (D261), a read restriction for each application has to come here too.
func (a *API) handleListGateVerdicts(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.GateVerdictFilter{Limit: 50, Outcome: domain.GateOutcome(q.Get("outcome"))}
	if f.Outcome != "" && !f.Outcome.Valid() {
		problem(w, http.StatusBadRequest, "validation", "outcome must be passed, blocked, run_failed, not_read or timed_out")
		return
	}
	if v := q.Get("application"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			problem(w, http.StatusBadRequest, "validation", "application must be the id of an application")
			return
		}
		f.Application = id
	}
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 {
		f.Limit = min(v, MaxLimit)
	}
	if c := q.Get("cursor"); c != "" {
		cur, err := sqlbuilder.DecodeCursor(c, a.hmacKey)
		if err != nil || cur.SortKey != "-asked" {
			problem(w, http.StatusBadRequest, "validation", "The cursor is invalid")
			return
		}
		at, terr := time.Parse(time.RFC3339Nano, cur.SortVal)
		id, ierr := uuid.Parse(cur.ID)
		if terr != nil || ierr != nil {
			problem(w, http.StatusBadRequest, "validation", "The cursor is invalid")
			return
		}
		f.After = &store.RunPosition{CreatedAt: at, ID: id}
	}
	res := GateVerdictsResponse{Items: []domain.GateVerdict{}}
	st, ok := a.store.(store.GateVerdicts)
	if !ok { // one process without PostgreSQL keeps none
		writeJSON(w, http.StatusOK, res)
		return
	}
	limit := f.Limit
	f.Limit++
	items, err := st.ListGateVerdicts(r.Context(), tenantID, f)
	if err != nil {
		if store.Unavailable(err) {
			unavailable(w)
			return
		}
		slog.Error("gate: the verdicts could not be read", "tenant", tenantID, "error", err)
		problem(w, http.StatusInternalServerError, "internal", "The verdicts of the CI gate could not be read")
		return
	}
	if len(items) > limit {
		items = items[:limit]
		last := items[limit-1]
		res.NextCursor = (&sqlbuilder.Cursor{SortKey: "-asked", SortVal: last.AskedAt.UTC().Format(time.RFC3339Nano), ID: last.ID.String()}).Encode(a.hmacKey)
	}
	res.Items = items
	writeJSON(w, http.StatusOK, res)
}
