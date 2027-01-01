package store_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/store"
)

func feedStates(ctx context.Context, t *testing.T, st *store.PostgresStore) map[string]domain.FeedState {
	t.Helper()
	list, err := st.ListFeedStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]domain.FeedState{}
	for _, s := range list {
		out[s.Feed] = s
	}
	return out
}

// A round says, while it runs, which feed is read, since when, and which one follows; when it is over, how long each took
// (D257). A scheduled round did not show at all: only a round asked for on the page put its feeds in the queue.
func TestFeedQueue_AScheduledRoundShowsItsQueue_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetFeedState(ctx, t, sys.Pool())
	up, _, _ := scheduledUpstream(t, 0)
	inKEV, goOn := make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if once.CompareAndSwap(false, true) {
			close(inKEV)
			<-goOn
		}
		http.Redirect(w, r, up.URL+"/kev.json", http.StatusFound)
	}))
	defer gate.Close()

	cfg := enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, OnlyDue: true, Interval: time.Hour, KEVURL: gate.URL, EPSSURL: up.URL + "/epss.csv.gz"}
	done := make(chan error, 1)
	go func() { done <- enrich.NewFeedSyncer(sys.Pool()).SyncAll(ctx, cfg, slog.Default()) }()
	select {
	case <-inKEV:
	case err := <-done:
		t.Fatalf("the round ended before KEV was read: %v", err)
	}
	got := feedStates(ctx, t, sys)
	if k := got["cisa_kev"]; k.Status != "syncing" || k.StartedAt == nil || k.QueuePosition != nil || k.LastSync != nil {
		t.Errorf("the feed being read: %+v", k)
	}
	if e := got["first_epss"]; e.Status != "queued" || e.QueuePosition == nil || *e.QueuePosition != 1 {
		t.Errorf("the feed behind it is number 1 in the queue: %+v", e)
	}
	close(goOn)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for name, s := range feedStates(ctx, t, sys) {
		if name != "cisa_kev" && name != "first_epss" {
			continue
		}
		if s.Status != "success" || s.QueuePosition != nil || s.LastSync == nil || s.FinishedAt == nil || s.DurationMs == nil || *s.DurationMs < 0 {
			t.Errorf("after the round, %s: %+v", name, s)
		}
	}
	first, err := sys.FeedFirstSync(ctx, "cisa_kev")
	if err != nil || first == nil {
		t.Fatalf("the first sync is recorded: %v, %v", first, err)
	}
	if err := enrich.NewFeedSyncer(sys.Pool()).SyncAll(ctx, enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, Only: "cisa_kev", KEVURL: up.URL + "/kev.json"}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if again, _ := sys.FeedFirstSync(ctx, "cisa_kev"); again == nil || !again.Equal(*first) {
		t.Errorf("a later sync moved the first one: %v, then %v", first, again)
	}
	if at, err := sys.FeedFirstSync(ctx, "no_such_feed"); at != nil || err != nil {
		t.Errorf("a feed that is not there: %v, %v", at, err)
	}
}

// A failure is not a sync: a feed that never worked must not say that it was synced today, and one that worked keeps the
// time it did.
func TestFeedQueue_AFailureIsNotTheLastSync_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetFeedState(ctx, t, sys.Pool())
	up, _, _ := scheduledUpstream(t, 1) // the first KEV request fails
	cfg := enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, Only: "cisa_kev", KEVURL: up.URL + "/kev.json", EPSSURL: up.URL + "/epss.csv.gz"}
	syncer := enrich.NewFeedSyncer(sys.Pool())
	if err := syncer.SyncAll(ctx, cfg, slog.Default()); err == nil {
		t.Fatal("the first request is answered with an error")
	}
	if s := feedStates(ctx, t, sys)["cisa_kev"]; s.Status != "error" || s.LastSync != nil || s.FinishedAt == nil || s.Error == nil {
		t.Errorf("after a first failure: %+v", s)
	}
	if err := syncer.SyncAll(ctx, cfg, slog.Default()); err != nil {
		t.Fatal(err)
	}
	ok := feedStates(ctx, t, sys)["cisa_kev"]
	cfg.KEVURL = up.URL + "/gone"
	if err := syncer.SyncAll(ctx, cfg, slog.Default()); err == nil {
		t.Fatal("an address that is not there must fail")
	}
	s := feedStates(ctx, t, sys)["cisa_kev"]
	if s.Status != "error" || s.LastSync == nil || !s.LastSync.Equal(*ok.LastSync) || !s.FinishedAt.After(*ok.FinishedAt) || s.Records != ok.Records {
		t.Errorf("a failure after a success keeps what is known: before %+v, after %+v", ok, s)
	}
}

// A restart in the middle of a round: the feed that was running failed, and those that waited are what they were.
func TestFeedQueue_ARestartChangesOnlyTheFeedThatRan_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	names := []string{"q_ran", "q_ok", "q_failed", "q_new"}
	clean := func() {
		_, _ = sys.Pool().Exec(context.Background(), `DELETE FROM feed_state WHERE feed = ANY($1)`, names)
	}
	clean()
	t.Cleanup(clean)
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO feed_state (feed, status, last_sync, error, queue_position) VALUES
		('q_ran', 'syncing', NOW(), NULL, NULL), ('q_ok', 'queued', NOW(), NULL, 1), ('q_failed', 'queued', NOW(), 'upstream down', 2), ('q_new', 'queued', NULL, NULL, 3)`); err != nil {
		t.Fatal(err)
	}
	resetFeedState(ctx, t, sys.Pool())
	up, _, _ := scheduledUpstream(t, 0)
	rctx, stop := context.WithCancel(ctx)
	synced := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		enrich.RunScheduler(rctx, sys.Pool(), enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, Interval: time.Hour, KEVURL: up.URL + "/kev.json", EPSSURL: up.URL + "/epss.csv.gz",
			OnSynced: func(context.Context) { synced <- struct{}{} }}, slog.Default())
	}()
	select {
	case <-synced:
	case <-ctx.Done():
		t.Fatal("no round ran")
	}
	stop()
	<-done
	got := feedStates(ctx, t, sys)
	for name, want := range map[string]string{"q_ran": "error", "q_ok": "success", "q_failed": "error", "q_new": "idle"} {
		if s := got[name]; s.Status != want || s.QueuePosition != nil {
			t.Errorf("%s: %+v, want status %s and no place in the queue", name, s, want)
		}
	}
	if e := got["q_failed"].Error; e == nil || *e != "upstream down" {
		t.Errorf("the reason of the earlier failure was lost: %v", e)
	}
}

// On a new installation the operator stores the ClusterFeed after the server has started. The first round waits for it, and
// a change of the resource is followed at once, not when the interval has passed (D257).
func TestFeedScheduler_WaitsForTheClusterFeedAndFollowsIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetFeedState(ctx, t, sys.Pool())
	early, earlyKEV, _ := scheduledUpstream(t, 0)
	one, oneKEV, oneEPSS := scheduledUpstream(t, 0)
	two, twoKEV, twoEPSS := scheduledUpstream(t, 0)
	spec := func(kev, epss string) *domain.FeedMirrorSpec {
		return &domain.FeedMirrorSpec{KEV: &domain.FeedMirrorSource{URL: kev + "/kev.json"}, EPSS: &domain.FeedMirrorSource{URL: epss + "/epss.csv.gz"}}
	}
	var mirror atomic.Pointer[domain.FeedMirrorSpec]
	cfg := enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, Interval: time.Hour, KEVURL: early.URL + "/kev.json", EPSSURL: early.URL + "/epss.csv.gz",
		AwaitMirror: 30 * time.Second, WatchEvery: 50 * time.Millisecond,
		Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) { return mirror.Load(), nil }}
	rctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { enrich.RunScheduler(rctx, sys.Pool(), cfg, slog.Default()); close(done) }()
	defer func() { stop(); <-done }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s did not happen (kev %d/%d/%d, epss %d/%d)", what, earlyKEV.Load(), oneKEV.Load(), twoKEV.Load(), oneEPSS.Load(), twoEPSS.Load())
			}
		}
	}
	time.Sleep(300 * time.Millisecond)
	if earlyKEV.Load() != 0 {
		t.Fatal("a round ran on the server's defaults before the ClusterFeed was there")
	}
	mirror.Store(spec(one.URL, one.URL))
	until("the first round, on the resource", func() bool { return oneKEV.Load() == 1 && oneEPSS.Load() == 1 })
	time.Sleep(400 * time.Millisecond)
	if oneKEV.Load() != 1 {
		t.Errorf("a ClusterFeed that did not change was read again: %d", oneKEV.Load())
	}
	mirror.Store(spec(two.URL, one.URL))
	until("the round after KEV's address changed", func() bool { return twoKEV.Load() == 1 })
	time.Sleep(400 * time.Millisecond)
	if oneEPSS.Load() != 1 || twoKEV.Load() != 1 {
		t.Errorf("only the feed that changed is read, and once: epss %d, kev %d", oneEPSS.Load(), twoKEV.Load())
	}
	// A change of which one feed fails is still one round: the failure waits for the next check, and the other is not read again.
	down, downKEV, downEPSS := scheduledUpstream(t, 1000)
	mirror.Store(spec(down.URL, down.URL))
	until("the round after both addresses changed", func() bool { return downKEV.Load() >= 1 && downEPSS.Load() >= 1 })
	time.Sleep(400 * time.Millisecond)
	if downKEV.Load() != 1 || downEPSS.Load() != 1 {
		t.Errorf("a feed that fails makes the round run again and again: kev %d, epss %d", downKEV.Load(), downEPSS.Load())
	}
	if earlyKEV.Load() != 0 {
		t.Error("the server's default address was read although the resource names one")
	}
}
