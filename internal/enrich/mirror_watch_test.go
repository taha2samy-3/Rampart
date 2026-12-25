package enrich

import (
	"context"
	"log/slog"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"rampart/internal/domain"
)

func TestRunOrder_NVDIsLast(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"cisa_kev", "nvd", "osv"}, []string{"cisa_kev", "osv", "nvd"}},
		{[]string{"nvd"}, []string{"nvd"}},
		{[]string{"osv", "euvd"}, []string{"osv", "euvd"}},
		{nil, []string{}},
	} {
		if got := runOrder(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("runOrder(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestChangedFeeds(t *testing.T) {
	off := false
	base := func() *domain.FeedMirrorSpec {
		return &domain.FeedMirrorSpec{
			KEV: &domain.FeedMirrorSource{URL: "https://a/kev"}, OSV: &domain.OSVSource{Ecosystems: []string{"npm"}},
			ExploitDB: &domain.FeedSource{}, Custom: []domain.CustomFeed{{Name: "acme", URL: "https://a/acme"}},
		}
	}
	for name, tc := range map[string]struct {
		change func(*domain.FeedMirrorSpec)
		want   []string
	}{
		"nothing":           {func(*domain.FeedMirrorSpec) {}, []string{}},
		"an address":        {func(m *domain.FeedMirrorSpec) { m.KEV.URL = "https://b/kev" }, []string{"cisa_kev"}},
		"an ecosystem":      {func(m *domain.FeedMirrorSpec) { m.OSV.Ecosystems = append(m.OSV.Ecosystems, "Go") }, []string{"osv"}},
		"the storage mode":  {func(m *domain.FeedMirrorSpec) { m.StorageMode = "full" }, []string{"osv"}},
		"a source added":    {func(m *domain.FeedMirrorSpec) { m.EUVD = &domain.FeedSource{} }, []string{"euvd"}},
		"a source removed":  {func(m *domain.FeedMirrorSpec) { m.ExploitDB = nil }, []string{}},
		"a switch":          {func(m *domain.FeedMirrorSpec) { m.EPSS = &domain.FeedMirrorSource{Enabled: &off} }, []string{"first_epss"}},
		"a custom feed":     {func(m *domain.FeedMirrorSpec) { m.Custom[0].URL = "https://b/acme" }, []string{"acme"}},
		"who is believed":   {func(m *domain.FeedMirrorSpec) { m.SourcePrecedence = []string{"nvd"} }, []string{}},
		"egress, every one": {func(m *domain.FeedMirrorSpec) { m.Egress = "deny" }, []string{"acme", "cisa_kev", "exploitdb", "first_epss", "nvd", "osv"}},
	} {
		to := base()
		tc.change(to)
		if got := sortedKeys(changedFeeds(base(), to)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if got := sortedKeys(changedFeeds(nil, base())); !reflect.DeepEqual(got, []string{"acme", "cisa_kev", "exploitdb", "osv"}) {
		t.Errorf("the first ClusterFeed changes what it names: %v", got)
	}
}

func TestAwaitMirror(t *testing.T) {
	var asked atomic.Int32
	cfg := FeedConfig{WatchEvery: 5 * time.Millisecond, AwaitMirror: 5 * time.Second, Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) {
		switch asked.Add(1) {
		case 1, 2:
			return nil, nil
		case 3:
			return nil, context.DeadlineExceeded // a read that failed is not "there is none"
		}
		return &domain.FeedMirrorSpec{}, nil
	}}
	start := time.Now()
	awaitMirror(context.Background(), cfg, slog.Default())
	if n := asked.Load(); n != 4 || time.Since(start) > 3*time.Second {
		t.Errorf("it must end when the ClusterFeed is there: asked %d times in %s", n, time.Since(start))
	}

	none := cfg
	none.AwaitMirror = 40 * time.Millisecond
	none.Mirror = func(context.Context) (*domain.FeedMirrorSpec, error) { return nil, nil }
	start = time.Now()
	awaitMirror(context.Background(), none, slog.Default())
	if d := time.Since(start); d < 40*time.Millisecond || d > 3*time.Second {
		t.Errorf("without a ClusterFeed it must end at its limit: %s", d)
	}

	none.AwaitMirror = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	awaitMirror(ctx, none, slog.Default())
	none.AwaitMirror = 0
	awaitMirror(context.Background(), none, slog.Default())
	if time.Since(start) > 3*time.Second {
		t.Error("a server that stops, and one that is not to wait, must not wait")
	}
}
