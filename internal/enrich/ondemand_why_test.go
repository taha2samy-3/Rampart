package enrich

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"rampart/internal/domain"
)

// Why names the two reasons only the server's configuration decides, and nothing else.
func TestOnDemandWhy(t *testing.T) {
	log := slog.Default()
	none := NewOnDemand(context.Background(), nil, FeedConfig{NVDDisabled: true}, log)
	if got := none.Why(context.Background(), "nvd"); got != FeedOffServerConfig {
		t.Errorf("NVD switched off in the configuration: %q", got)
	}
	if got := none.Why(context.Background(), "osv"); got != FeedOffNoEcosystem {
		t.Errorf("OSV with no ecosystem: %q", got)
	}
	for _, feed := range []string{"cisa_kev", "first_epss", "vulnrichment", "custom"} {
		if got := none.Why(context.Background(), feed); got != "" {
			t.Errorf("%s: only NVD and OSV can be off by the configuration, got %q", feed, got)
		}
	}

	ok := NewOnDemand(context.Background(), nil, FeedConfig{OSVEcosystems: []string{"Go"}}, log)
	if got := ok.Why(context.Background(), "osv"); got != "" || ok.Why(context.Background(), "nvd") != "" {
		t.Errorf("OSV with an ecosystem and NVD left on run: %q", got)
	}

	// the ClusterFeed can name the ecosystems, and then OSV runs
	fromResource := NewOnDemand(context.Background(), nil, FeedConfig{Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) {
		return &domain.FeedMirrorSpec{OSV: &domain.OSVSource{Ecosystems: []string{"PyPI"}}}, nil
	}}, log)
	if got := fromResource.Why(context.Background(), "osv"); got != "" {
		t.Errorf("OSV with an ecosystem from the ClusterFeed runs: %q", got)
	}
}

// D259: the page names the ecosystems that a round reads, which are the ClusterFeed's when it says so.
func TestOnDemandEcosystems(t *testing.T) {
	ctx := context.Background()
	var mirror *domain.FeedMirrorSpec
	o := NewOnDemand(ctx, nil, FeedConfig{OSVEcosystems: []string{"Go"}, Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) { return mirror, nil }}, slog.Default())
	if got := strings.Join(o.Ecosystems(ctx), ","); got != "Go" {
		t.Errorf("the server's own: %q", got)
	}
	mirror = &domain.FeedMirrorSpec{OSV: &domain.OSVSource{Ecosystems: []string{"npm", "Debian"}}}
	if got := strings.Join(o.Ecosystems(ctx), ","); got != "npm,Debian" {
		t.Errorf("the ClusterFeed's: %q", got)
	}
}

func TestOSVProgress(t *testing.T) {
	str := func(s string) *string { return &s }
	for name, c := range map[string]*string{"none": nil, "not JSON": str("etag-1"), "another version": str(`{"v":99,"ecosystems":{"Go":{"records":1}}}`)} {
		if records, added := OSVProgress(c); len(records) != 0 || records == nil || !added.IsZero() {
			t.Errorf("%s: %v %v", name, records, added)
		}
	}
	records, added := OSVProgress(str(`{"v":1,"ecosystems":{"Go":{"records":7}},"added":"2026-12-25T10:00:00Z"}`))
	if records["Go"] != 7 || added.Hour() != 10 {
		t.Errorf("%v %v", records, added)
	}
}
