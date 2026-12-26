package query

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// SetJobRetry lets an administrator ask again for a job that failed. Without it (no job queue) the button answers 501.
func (a *API) SetJobRetry(f store.JobRetry) { a.jobRetry = f }

// handleRetryJob is POST /api/v1/jobs/{id}/retry: a job that failed for good is tried again (D267).
func (a *API) handleRetryJob(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermManageIntegrations)
	if !ok {
		return
	}
	jc, ok := a.store.(store.JobController)
	if !ok || a.jobRetry == nil {
		problem(w, http.StatusNotImplemented, "unsupported", "Trying a job again needs PostgreSQL")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		problem(w, http.StatusBadRequest, "invalid-request", "The job id is a positive number")
		return
	}
	failed, err := jc.RetryJob(r.Context(), tenantID, id, a.jobRetry)
	switch {
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "not-found", "No such job. Jobs that ended are kept for a few days")
		return
	case errors.Is(err, store.ErrJobNotFailed):
		problem(w, http.StatusConflict, "job-not-failed", "Only a job that failed can be tried again. This one runs, waits or ended well")
		return
	case errors.Is(err, store.ErrJobFinal):
		problem(w, http.StatusConflict, "job-final", "Another attempt would end the same way: the report is no longer stored or is not the one that was sent, or the work was done since. Send the report again")
		return
	case store.Unavailable(err):
		unavailable(w)
		return
	case err != nil:
		problem(w, http.StatusInternalServerError, "internal", "The job could not be put back in the queue")
		return
	}
	if failed != nil && !a.retryAnalysis(w, r, tenantID, *failed) {
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// retryAnalysis asks again for an analysis that failed, under the cooldown of every manual analysis. It writes the answer when it does not.
func (a *API) retryAnalysis(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, f store.FailedAnalysis) bool {
	st, ok := a.store.(domain.AnalysisStore)
	if a.analysis == nil || !ok {
		problem(w, http.StatusConflict, "analysis-disabled", "Analysis is switched off on this server (analysis.enabled)")
		return false
	}
	all, err := st.ListSBOMAnalyses(r.Context(), tenantID, f.SBOMID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "The analyses of the SBOM could not be read")
		return false
	}
	mine := slices.DeleteFunc(all, func(an domain.SBOMAnalysis) bool { return an.Analyzer != f.Analyzer })
	if until := a.cooldownOf(mine); until != nil {
		tooSoon(w, "analysis-cooldown", "Somebody asked for this analysis a moment ago.", time.Until(*until))
		return false
	}
	queued, err := a.analysis.Retry(r.Context(), tenantID, f.SBOMID, f.Analyzer)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "The analysis could not be queued")
		return false
	}
	if !queued {
		problem(w, http.StatusConflict, "job-not-failed", "This analysis is already queued or running")
		return false
	}
	return true
}

// handleRunTask is POST /api/v1/schedule/{id}/run: a scheduled task runs now and not at its time (D267).
func (a *API) handleRunTask(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermSyncFeeds) // a run works for every tenant, as a sync of the feeds does
	if !ok {
		return
	}
	jc, ok := a.store.(store.JobController)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Running a scheduled task needs PostgreSQL")
		return
	}
	err := jc.RequestTask(r.Context(), tenantID, r.PathValue("id"))
	var soon store.ErrTaskTooSoon
	switch {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "not-found", "No such scheduled task on this server")
	case errors.Is(err, store.ErrTaskNotOffered):
		problem(w, http.StatusConflict, "task-not-offered", "This task is not started here: it comes round every few minutes, or it is a feed, which the Feeds page syncs")
	case errors.Is(err, store.ErrTaskBusy):
		problem(w, http.StatusConflict, "task-busy", "The task runs now, or is about to")
	case errors.As(err, &soon):
		tooSoon(w, "task-cooldown", "The task ran less than 5 minutes ago.", soon.Wait)
	case store.Unavailable(err):
		unavailable(w)
	default:
		problem(w, http.StatusInternalServerError, "internal", "The task could not be asked for")
	}
}

func tooSoon(w http.ResponseWriter, code, what string, wait time.Duration) {
	secs := int(wait.Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	problem(w, http.StatusTooManyRequests, code, fmt.Sprintf("%s Try again in %d seconds.", what, secs))
}
