package query

import (
	"net/http"
	"slices"
	"time"

	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// JobsResponse is the payload for GET /api/v1/jobs.
type JobsResponse struct {
	domain.JobBoard
	Schedule []domain.ScheduledTask `json:"schedule"`
}

// handleListJobs is GET /api/v1/jobs: what works in the background for the tenant, for every member (D261). A
// member reads every application of the tenant, so nothing is left out here; a read restriction for each application has to come here too.
func (a *API) handleListJobs(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	res := JobsResponse{JobBoard: domain.JobBoard{Lanes: []domain.JobLane{}, Running: []domain.BackgroundJob{}, Recent: []domain.BackgroundJob{}}, Schedule: []domain.ScheduledTask{}}
	rd, ok := a.store.(store.JobReader)
	if !ok { // one process without PostgreSQL: it has no queue and keeps no record
		writeJSON(w, http.StatusOK, res)
		return
	}
	board, err := rd.TenantJobs(r.Context(), tenantID)
	if err == nil {
		res.JobBoard = *board
		res.Schedule, err = rd.ScheduledTasks(r.Context(), tenantID)
	}
	if err != nil {
		if store.Unavailable(err) {
			unavailable(w)
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "The jobs could not be read")
		return
	}
	a.feedsInSchedule(r, res.Schedule)
	writeJSON(w, http.StatusOK, res)
}

// feedsInSchedule takes what the feeds do from their own state. Each feed has its own time, so the next round is when the
// first of them is due, and the round of one feed is not the start of an interval for all.
func (a *API) feedsInSchedule(r *http.Request, tasks []domain.ScheduledTask) {
	i := slices.IndexFunc(tasks, func(t domain.ScheduledTask) bool { return t.ID == schedule.Feeds })
	if i < 0 {
		return
	}
	_, items, err := a.getFeedItemsAndMirror(r.Context())
	if err != nil {
		return
	}
	t := &tasks[i]
	t.State, t.NextAt = "idle", nil
	var retry time.Duration
	if sch, ok := a.feedSync.(FeedScheduled); ok {
		_, retry = sch.Schedule()
	}
	for _, f := range items {
		at := f.NextSync
		if f.Status == "error" && f.LastAttempt != nil && retry > 0 {
			next := f.LastAttempt.Add(retry)
			at = &next
		}
		switch {
		case f.Status == "syncing" || f.Status == "queued":
			t.State = "running"
		case at != nil && (t.NextAt == nil || at.Before(*t.NextAt)):
			t.NextAt = at
		}
	}
}
