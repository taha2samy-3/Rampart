package enrich

import (
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"time"

	"rampart/internal/domain"
)

// feedWatchEvery is how often the scheduler looks whether the ClusterFeed changed. It is one read of one row.
const feedWatchEvery = 30 * time.Second

func (c FeedConfig) watchEvery() time.Duration {
	if c.WatchEvery > 0 {
		return c.WatchEvery
	}
	return feedWatchEvery
}

// readMirror returns the ClusterFeed in force (nil: there is none); ok is false when it could not be read.
func readMirror(ctx context.Context, cfg FeedConfig) (m *domain.FeedMirrorSpec, ok bool) {
	if cfg.Mirror == nil {
		return nil, true
	}
	m, err := cfg.Mirror(ctx)
	return m, err == nil
}

// awaitMirror waits until a ClusterFeed is there, at most cfg.AwaitMirror.
func awaitMirror(ctx context.Context, cfg FeedConfig, log *slog.Logger) {
	if cfg.AwaitMirror <= 0 || cfg.Mirror == nil {
		return
	}
	if m, ok := readMirror(ctx, cfg); ok && m != nil {
		return
	}
	log.Info("feeds: waiting for the ClusterFeed before the first sync", "at_most", cfg.AwaitMirror)
	end := time.NewTimer(cfg.AwaitMirror)
	defer end.Stop()
	look := time.NewTicker(min(2*time.Second, cfg.watchEvery()))
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end.C:
			log.Warn("feeds: no ClusterFeed came; the feeds are read from the server's own settings until there is one", "waited", cfg.AwaitMirror)
			return
		case <-look.C:
			if m, ok := readMirror(ctx, cfg); ok && m != nil {
				return
			}
		}
	}
}

// changedFeeds names the feeds whose part of the ClusterFeed is not the same in both. The egress rule and the storage mode
// are about every feed they reach; the order in which sources are believed changes no download.
func changedFeeds(from, to *domain.FeedMirrorSpec) map[string]bool {
	a, b := feedParts(from), feedParts(to)
	out := map[string]bool{}
	for name, part := range b {
		if a[name] != part {
			out[name] = true
		}
	}
	return out // a feed that is only in `from` is not read any more: the next round removes what it brought
}

func feedParts(m *domain.FeedMirrorSpec) map[string]string {
	if m == nil {
		m = &domain.FeedMirrorSpec{}
	}
	part := func(v any) string {
		b, _ := json.Marshal([]any{m.Egress, v})
		return string(b)
	}
	out := map[string]string{
		"cisa_kev": part(m.KEV), "first_epss": part(m.EPSS), "nvd": part(m.NVD), SourceOSV: part([]any{m.StorageMode, m.OSV}),
	}
	for name, src := range map[string]*domain.FeedSource{
		SourceVulnrichment: m.Vulnrichment, SourceExploitDB: m.ExploitDB, SourceMetasploit: m.Metasploit,
		SourceEUVD: m.EUVD, SourceVulnCheckKEV: m.VulnCheckKEV, SourceSPDXLicenses: m.SPDXLicenses,
	} {
		if src != nil {
			out[name] = part(src)
		}
	}
	for _, c := range m.Custom {
		out[c.Name] = part(c)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
