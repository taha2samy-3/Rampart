package store_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"rampart/internal/domain"
	"rampart/internal/enrich"
)

// D94: the API (application role) stages a pushed feed; the syncer (system role) loads it into the global
// exploitation table. Nothing staged yet keeps the feed's earlier rows.
func TestFeedPush_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	appStore, sys := setupStores(t, ctx)
	none := httptest.NewServer(http.NotFoundHandler()) // KEV and EPSS are not what this test reads
	defer none.Close()
	mirror := &domain.FeedMirrorSpec{Custom: []domain.CustomFeed{{Name: "vulndb-push", Format: domain.CustomFeedIntelJSONL, PushTokenFile: "/var/run/x"}}}
	cfg := enrich.FeedConfig{AllowLoopback: true, KEVURL: none.URL, EPSSURL: none.URL, NVDURL: none.URL, Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) { return mirror, nil }}
	syncer := enrich.NewFeedSyncer(sys.Pool())
	_, _ = sys.Pool().Exec(ctx, `DELETE FROM feed_push WHERE feed = 'vulndb-push'`)
	// Nothing was pushed yet: that is no error, and no sync either. A server of before this rule said that it had synced.
	state := func() (status string, last *time.Time, errText string) {
		t.Helper()
		if err := sys.Pool().QueryRow(ctx, `SELECT status, last_sync, coalesce(error, '') FROM feed_state WHERE feed = 'vulndb-push'`).Scan(&status, &last, &errText); err != nil {
			t.Fatal(err)
		}
		return status, last, errText
	}
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO feed_state (feed, status, last_sync, records) VALUES ('vulndb-push', 'success', NOW(), 0)
		ON CONFLICT (feed) DO UPDATE SET status = 'success', last_sync = NOW()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = sys.Pool().Exec(ctx, `DELETE FROM feed_state WHERE feed = 'vulndb-push'`) })
	_ = syncer.SyncAll(ctx, cfg, slog.Default())
	if status, last, errText := state(); status != "idle" || last != nil || errText != "" {
		t.Fatalf("before the first file: %s, last sync %v, %q", status, last, errText)
	}

	body := []byte(`{"id":"CVE-2099-7777","exploited":true,"maturity":"weaponized","reportedAt":"2099-01-01","evidence":"vendor"}` + "\n")
	if err := appStore.StageFeedPush(ctx, "vulndb-push", body, "x", 1); err != nil {
		t.Fatalf("the application role stages: %v", err)
	}
	_ = syncer.SyncAll(ctx, cfg, slog.Default())
	var maturity string
	if err := sys.Pool().QueryRow(ctx, `SELECT e.maturity FROM vulnerability_exploitation e WHERE e.source = 'vulndb-push' AND e.vulnerability_id = 'CVE-2099-7777'`).Scan(&maturity); err != nil || maturity != "weaponized" {
		t.Fatalf("the pushed record is loaded by the syncer: %q %v", maturity, err)
	}
	if status, last, errText := state(); status != "success" || last == nil || errText != "" {
		t.Fatalf("after the first file: %s, last sync %v, %q", status, last, errText)
	}
	if _, err := appStore.Pool().Exec(ctx, `INSERT INTO vulnerability_exploitation (vulnerability_id, source, exploited, maturity) VALUES ('CVE-2099-7777', 'forged', true, 'weaponized')`); err == nil {
		t.Fatal("the application role must not write the exploitation table itself (D19)")
	}
}
