package query_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// jobStore is a store with a queue.
type jobStore struct {
	*ingest.MemoryStore
	board          domain.JobBoard
	tasks          []domain.ScheduledTask
	boardErr, tErr error
}

func (s *jobStore) TenantJobs(context.Context, uuid.UUID) (*domain.JobBoard, error) {
	b := s.board
	return &b, s.boardErr
}

func (s *jobStore) ScheduledTasks(context.Context, uuid.UUID) ([]domain.ScheduledTask, error) {
	return append([]domain.ScheduledTask{}, s.tasks...), s.tErr
}

type everySix struct{ fakeSync }

func (everySix) Schedule() (every, retry time.Duration) { return 6 * time.Hour, 15 * time.Minute }

var jobsTenant = uuid.MustParse("01931f6a-0000-7000-8000-000000000000")

func getJobs(t *testing.T, mux http.Handler, token string) (int, query.JobsResponse) {
	t.Helper()
	r := httptest.NewRequest("GET", "/api/v1/jobs", nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	var res query.JobsResponse
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.Lanes == nil || res.Running == nil || res.Recent == nil || res.Schedule == nil {
			t.Errorf("a list is null: %s", w.Body)
		}
	}
	return w.Code, res
}

func TestJobs_WhoMayRead(t *testing.T) {
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()
	job := func(id int64, app *uuid.UUID) domain.BackgroundJob {
		return domain.BackgroundJob{ID: id, Kind: domain.JobReport, State: domain.JobDone, ApplicationID: app}
	}
	last := job(2, &b)
	s := &jobStore{MemoryStore: ingest.NewMemoryStore(), board: domain.JobBoard{
		Lanes:   []domain.JobLane{{Kind: domain.JobReport, Running: 2, Last: &last}},
		Running: []domain.BackgroundJob{job(1, &a), job(2, &b)},
		Recent:  []domain.BackgroundJob{job(3, &a), job(4, &b), job(5, nil)},
	}}
	authn := auth.NewAuthenticatorWithStore(s.MemoryStore)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(s, nil, authn).RegisterRoutes(mux)
	_ = s.CreateApplication(ctx, &domain.Application{ID: a, TenantID: jobsTenant, Name: "payments", Slug: "payments"})
	_ = s.CreateApplication(ctx, &domain.Application{ID: b, TenantID: jobsTenant, Name: "search", Slug: "search"})

	if code, _ := getJobs(t, mux, ""); code != http.StatusUnauthorized {
		t.Errorf("nobody: %d", code)
	}
	viewer, rec, _ := auth.GenerateToken(jobsTenant, auth.RoleViewer, "viewer", []string{"*"}, time.Hour)
	_ = s.SaveToken(ctx, rec)
	code, all := getJobs(t, mux, viewer)
	if code != http.StatusOK || len(all.Running) != 2 || len(all.Recent) != 3 || all.Lanes[0].Last == nil {
		t.Errorf("a viewer sees the work of the tenant: %d %+v", code, all)
	}
}

func TestJobs_WhenTheyCannotBeRead(t *testing.T) {
	for name, c := range map[string]struct {
		board, tasks error
		want         int
	}{
		"the queue, in time":    {context.DeadlineExceeded, nil, http.StatusServiceUnavailable},
		"the schedule, in time": {nil, context.DeadlineExceeded, http.StatusServiceUnavailable},
	} {
		s := &jobStore{MemoryStore: ingest.NewMemoryStore(), boardErr: c.board, tErr: c.tasks}
		authn := auth.NewAuthenticatorWithStore(s.MemoryStore)
		mux := http.NewServeMux()
		query.NewAPIWithAuth(s, nil, authn).RegisterRoutes(mux)
		if code, _ := getJobs(t, mux, authn.DefaultAdminToken(jobsTenant)); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	// One process without PostgreSQL has no queue: empty lists, not an error.
	st := ingest.NewMemoryStore()
	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	if code, res := getJobs(t, mux, authn.DefaultAdminToken(jobsTenant)); code != http.StatusOK || len(res.Lanes)+len(res.Schedule) != 0 {
		t.Errorf("without a queue: %d %+v", code, res)
	}
}

// Each feed has its own time, so the row of the feeds says what the Feeds page says and not "started plus six hours".
func TestJobs_TheRowOfTheFeeds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	msg := "HTTP 403"
	for name, c := range map[string]struct {
		feeds []domain.FeedState
		state string
		next  *time.Time
	}{
		"the first that is due": {[]domain.FeedState{{Feed: "cisa_kev", Status: "success", LastSync: ago(5 * time.Hour)}, {Feed: "first_epss", Status: "success", LastSync: ago(time.Hour)}},
			"idle", ago(-time.Hour)},
		"one that failed is tried again soon": {[]domain.FeedState{{Feed: "cisa_kev", Status: "error", Error: &msg, FinishedAt: ago(5 * time.Minute), StartedAt: ago(6 * time.Minute)}, {Feed: "first_epss", Status: "success", LastSync: ago(time.Hour)}},
			"idle", nil},
		"one runs":     {[]domain.FeedState{{Feed: "cisa_kev", Status: "syncing", StartedAt: ago(time.Minute)}}, "running", nil},
		"one waits":    {[]domain.FeedState{{Feed: "cisa_kev", Status: "queued"}}, "running", nil},
		"none ran yet": {nil, "idle", nil},
	} {
		s := &jobStore{MemoryStore: ingest.NewMemoryStore(), tasks: []domain.ScheduledTask{
			{ID: "deadlines", State: "late", NextAt: ago(time.Hour)}, {ID: "feeds", EverySeconds: 21600, State: "late", NextAt: ago(time.Hour)}}}
		for _, f := range c.feeds {
			s.SetFeedState(f)
		}
		authn := auth.NewAuthenticatorWithStore(s.MemoryStore)
		api := query.NewAPIWithAuth(s, nil, authn)
		api.SetFeedSyncer(everySix{})
		mux := http.NewServeMux()
		api.RegisterRoutes(mux)
		code, res := getJobs(t, mux, authn.DefaultAdminToken(jobsTenant))
		if code != http.StatusOK || len(res.Schedule) != 2 {
			t.Fatalf("%s: %d %+v", name, code, res)
		}
		if res.Schedule[0].State != "late" {
			t.Errorf("%s: another task changed: %+v", name, res.Schedule[0])
		}
		got := res.Schedule[1]
		if got.State != c.state {
			t.Errorf("%s: state %q, want %q", name, got.State, c.state)
		}
		if c.next != nil && (got.NextAt == nil || !got.NextAt.Equal(*c.next)) {
			t.Errorf("%s: next %v, want %v", name, got.NextAt, c.next)
		}
		if name == "one that failed is tried again soon" && (got.NextAt == nil || got.NextAt.After(now.Add(15*time.Minute))) {
			t.Errorf("%s: next %v", name, got.NextAt)
		}
		if name == "none ran yet" && got.NextAt != nil {
			t.Errorf("%s: a time that nobody knows: %v", name, got.NextAt)
		}
	}
}
