package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGitHubLatest_ReleaseTagPeelingAndFallback(t *testing.T) {
	var mu sync.Mutex
	var auths, versions []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		versions = append(versions, r.Header.Get("X-GitHub-Api-Version"))
		mu.Unlock()
		switch r.URL.EscapedPath() {
		case "/api/v3/repos/actions/checkout/releases/latest":
			_, _ = w.Write([]byte(`{"tag_name":"v4.2.2","published_at":"2024-11-01T12:00:00Z","draft":false,"prerelease":false}`))
		case "/api/v3/repos/actions/checkout/git/ref/tags/v4.2.2":
			// Annotated tag pointing to a tag object that peels to the commit SHA.
			_, _ = w.Write([]byte(`{"object":{"type":"tag","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`))
		case "/api/v3/repos/actions/checkout/git/tags/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":
			_, _ = w.Write([]byte(`{"object":{"type":"commit","sha":"11BD71901BB5B14A51823B1670D0081C744F12A0"}}`))
		case "/api/v3/repos/acme/notagrel/releases/latest":
			http.NotFound(w, r)
		case "/api/v3/repos/acme/notagrel/tags":
			_, _ = w.Write([]byte(`[
				{"name":"v2.0.0-rc.1","commit":{"sha":"9999999999999999999999999999999999999999"}},
				{"name":"v1.9.0","commit":{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
				{"name":"v1.10.0","commit":{"sha":"cccccccccccccccccccccccccccccccccccccccc"}}
			]`))
		case "/api/v3/repos/acme/notagrel/git/ref/tags/v1.10.0":
			// Lightweight tag pointing directly to a commit.
			_, _ = w.Write([]byte(`{"object":{"type":"commit","sha":"cccccccccccccccccccccccccccccccccccccccc"}}`))
		case "/api/v3/repos/acme/notagrel/commits/v1.10.0":
			_, _ = w.Write([]byte(`{"commit":{"committer":{"date":"2025-05-10T08:30:00Z"}}}`))
		case "/api/v3/repos/acme/draftonly/releases/latest":
			_, _ = w.Write([]byte(`{"tag_name":"v3.0.0-beta.1","draft":false,"prerelease":true}`))
		case "/api/v3/repos/acme/draftonly/tags":
			_, _ = w.Write([]byte(`[{"name":"v2.4.1","commit":{"sha":"dddddddddddddddddddddddddddddddddddddddd"}}]`))
		case "/api/v3/repos/acme/draftonly/git/ref/tags/v2.4.1":
			_, _ = w.Write([]byte(`{"object":{"type":"commit","sha":"dddddddddddddddddddddddddddddddddddddddd"}}`))
		case "/api/v3/repos/acme/draftonly/commits/v2.4.1":
			_, _ = w.Write([]byte(`{"commit":{"author":{"date":"2025-02-01T09:00:00Z"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	regs := []Registry{{Key: "ghes", Ecosystem: "github", URL: srv.URL + "/api/v3", Token: "ghs_test", RateLimitPerMinute: 6000}}
	res := NewResolver()
	res.HTTP = srv.Client()
	ctx := context.Background()

	got, err := res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "actions", Name: "checkout"})
	if err != nil {
		t.Fatalf("checkout: %v", err)
	}
	if got.Version != "v4.2.2" || got.CommitSHA != "11bd71901bb5b14a51823b1670d0081c744f12a0" || got.Registry != "ghes" {
		t.Fatalf("checkout got %+v", got)
	}
	if got.Published == nil || got.Published.Format(time.RFC3339) != "2024-11-01T12:00:00Z" {
		t.Fatalf("checkout published: %v", got.Published)
	}

	got, err = res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "acme", Name: "notagrel"})
	if err != nil {
		t.Fatalf("notagrel: %v", err)
	}
	if got.Version != "v1.10.0" || got.CommitSHA != "cccccccccccccccccccccccccccccccccccccccc" {
		t.Fatalf("notagrel must prefer highest stable tag v1.10.0 over v1.9.0 and v2.0.0-rc.1: %+v", got)
	}
	if got.Published == nil || got.Published.Format(time.RFC3339) != "2025-05-10T08:30:00Z" {
		t.Fatalf("notagrel published date from commit: %v", got.Published)
	}

	got, err = res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "acme", Name: "draftonly"})
	if err != nil {
		t.Fatalf("draftonly: %v", err)
	}
	if got.Version != "v2.4.1" || got.Published == nil || got.Published.Format(time.RFC3339) != "2025-02-01T09:00:00Z" {
		t.Fatalf("prerelease releases/latest must fall back to stable tag and author date: %+v", got)
	}

	mu.Lock()
	defer mu.Unlock()
	for i := range auths {
		if auths[i] != "Bearer ghs_test" {
			t.Errorf("request %d missing Bearer token: %q", i, auths[i])
		}
		if versions[i] != "2022-11-28" {
			t.Errorf("request %d missing X-GitHub-Api-Version: %q", i, versions[i])
		}
	}
}

func TestResolveGitHubRef_FastPathTagsCacheAndCompare(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/repos/actions/checkout/tags":
			_, _ = w.Write([]byte(`[
				{"name":"v4","commit":{"sha":"a81bbbf8298c0fa03ea29cdc473d45769f953675"}},
				{"name":"v4.1.0-beta.1","commit":{"sha":"a81bbbf8298c0fa03ea29cdc473d45769f953675"}},
				{"name":"v4.1.0","commit":{"sha":"a81bbbf8298c0fa03ea29cdc473d45769f953675"}}
			]`))
		case "/repos/actions/checkout/compare/a81bbbf...11bd71901bb5b14a51823b1670d0081c744f12a0":
			// GitHub reports head (latest commit) is ahead of base (a81bbbf) => installed is behind by 12 commits.
			_, _ = w.Write([]byte(`{
				"status":"ahead","ahead_by":12,"behind_by":0,
				"base_commit":{"commit":{"committer":{"date":"2024-06-01T10:00:00Z"}}}
			}`))
		case "/repos/actions/checkout/compare/deadbeef...11bd71901bb5b14a51823b1670d0081c744f12a0":
			_, _ = w.Write([]byte(`{"status":"diverged","ahead_by":5,"behind_by":3}`))
		case "/repos/actions/checkout/commits/deadbeef":
			_, _ = w.Write([]byte(`{"commit":{"committer":{"date":"2024-03-15T00:00:00Z"}}}`))
		case "/repos/actions/checkout/compare/cafebabe...11bd71901bb5b14a51823b1670d0081c744f12a0":
			_, _ = w.Write([]byte(`{"status":"behind","ahead_by":0,"behind_by":4}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := NewResolver()
	res.HTTP = srv.Client()
	regs := []Registry{{Key: "gh", Ecosystem: "github", URL: srv.URL, CacheValidity: time.Hour, RateLimitPerMinute: 6000}}
	pkg := Package{Ecosystem: "github", Namespace: "actions", Name: "checkout"}
	ctx := context.Background()

	// Fast path: short SHA and full SHA matching latestCommit make 0 HTTP calls.
	for _, sha := range []string{"11bd719", "11BD71901BB5B14A51823B1670D0081C744F12A0"} {
		ref, err := res.ResolveGitHubRef(ctx, srv.Client(), regs, pkg, sha, "v4.2.2", "11bd71901bb5b14a51823b1670d0081c744f12a0")
		if err != nil {
			t.Fatalf("fast path %s: %v", sha, err)
		}
		if ref.ResolvedTag != "v4.2.2" || ref.CompareStatus != "identical" || ref.BehindBy == nil || *ref.BehindBy != 0 {
			t.Fatalf("fast path %s got %+v", sha, ref)
		}
	}
	mu.Lock()
	if len(paths) != 0 {
		t.Fatalf("fast path must not hit HTTP, got %v", paths)
	}
	mu.Unlock()

	// Outdated tagged SHA: prefers stable v4.1.0 over floating v4 and v4.1.0-beta.1.
	ref, err := res.ResolveGitHubRef(ctx, srv.Client(), regs, pkg, "a81bbbf", "v4.2.2", "11bd71901bb5b14a51823b1670d0081c744f12a0")
	if err != nil {
		t.Fatalf("a81bbbf: %v", err)
	}
	if ref.ResolvedTag != "v4.1.0" || ref.CompareStatus != "behind" || ref.BehindBy == nil || *ref.BehindBy != 12 {
		t.Fatalf("a81bbbf got %+v", ref)
	}
	if ref.PublishedAt == nil || ref.PublishedAt.Format(time.RFC3339) != "2024-06-01T10:00:00Z" {
		t.Fatalf("a81bbbf published date: %v", ref.PublishedAt)
	}

	// Diverged untagged SHA falls back to /commits/{sha} for date and reuses cached /tags.
	ref, err = res.ResolveGitHubRef(ctx, srv.Client(), regs, pkg, "deadbeef", "v4.2.2", "11bd71901bb5b14a51823b1670d0081c744f12a0")
	if err != nil {
		t.Fatalf("deadbeef: %v", err)
	}
	if ref.ResolvedTag != "" || ref.CompareStatus != "diverged" || ref.BehindBy != nil {
		t.Fatalf("deadbeef got %+v", ref)
	}
	if ref.PublishedAt == nil || ref.PublishedAt.Format(time.RFC3339) != "2024-03-15T00:00:00Z" {
		t.Fatalf("deadbeef fallback date: %v", ref.PublishedAt)
	}

	// Ahead SHA maps GitHub's "behind" to installed being "ahead".
	ref, err = res.ResolveGitHubRef(ctx, srv.Client(), regs, pkg, "cafebabe", "v4.2.2", "11bd71901bb5b14a51823b1670d0081c744f12a0")
	if err != nil {
		t.Fatalf("cafebabe: %v", err)
	}
	if ref.CompareStatus != "ahead" || ref.BehindBy != nil {
		t.Fatalf("cafebabe got %+v", ref)
	}

	mu.Lock()
	defer mu.Unlock()
	tagCalls := 0
	for _, p := range paths {
		if p == "/repos/actions/checkout/tags" {
			tagCalls++
		}
	}
	if tagCalls != 1 {
		t.Fatalf("expected /tags to be cached once across 3 calls, got %d (%v)", tagCalls, paths)
	}
}

func TestGitHub_RateLimitAndPublished(t *testing.T) {
	resetAt := time.Now().UTC().Add(20 * time.Minute).Truncate(time.Second)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/org/r403/releases/latest":
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetAt.Unix(), 10))
			w.WriteHeader(http.StatusForbidden)
		case "/repos/org/r429/releases/latest":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/repos/org/ok/commits/v4.1.0":
			_, _ = w.Write([]byte(`{"commit":{"committer":{"date":"2024-04-20T15:00:00Z"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := NewResolver()
	res.HTTP = srv.Client()
	regs := []Registry{{Key: "gh-pub", Ecosystem: "github", URL: srv.URL, RateLimitPerMinute: 6000}}
	ctx := context.Background()

	_, err := res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "org", Name: "r403"})
	var rl *RateLimitError
	if !errors.As(err, &rl) || rl.Registry != "gh-pub" || !rl.ResetAt.Equal(resetAt) {
		t.Fatalf("403 rate limit: got err=%v rl=%+v want reset=%v", err, rl, resetAt)
	}

	_, err = res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "org", Name: "r429"})
	rl = nil
	if !errors.As(err, &rl) || rl.Registry != "gh-pub" || time.Until(rl.ResetAt) < 90*time.Second || time.Until(rl.ResetAt) > 150*time.Second {
		t.Fatalf("429 Retry-After: got err=%v rl=%+v", err, rl)
	}

	dates, err := res.Published(ctx, srv.Client(), regs, Package{Ecosystem: "github", Namespace: "org", Name: "ok"}, []string{"v4.1.0"})
	if err != nil || dates["v4.1.0"].Format(time.RFC3339) != "2024-04-20T15:00:00Z" {
		t.Fatalf("githubPublished: dates=%v err=%v", dates, err)
	}
}

func TestIsGitSHA(t *testing.T) {
	for _, s := range []string{"11bd719", "11BD71901BB5B14A51823B1670D0081C744F12A0", "  abcdef0  ", strings.Repeat("1", 40)} {
		if !IsGitSHA(s) {
			t.Errorf("IsGitSHA(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "v4.2.2", "4.2.2", "123456", "20240131", "20240131123456", "xyz1234", strings.Repeat("a", 41)} {
		if IsGitSHA(s) {
			t.Errorf("IsGitSHA(%q) = true, want false", s)
		}
	}
}

func TestGitHub_SecondaryRateLimitPeelErrorAndTagHelpers(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/org/secondary/releases/latest":
			// Secondary/abuse limit: 403 with Retry-After while X-RateLimit-Remaining is non-zero.
			w.Header().Set("X-RateLimit-Remaining", "50")
			w.Header().Set("Retry-After", "90")
			w.WriteHeader(http.StatusForbidden)
		case "/repos/org/peel-rl/releases/latest":
			_, _ = w.Write([]byte(`{"tag_name":"v4.2.2","published_at":"2024-11-01T12:00:00Z"}`))
		case "/repos/org/peel-rl/git/ref/tags/v4.2.2":
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := NewResolver()
	res.HTTP = srv.Client()
	regs := []Registry{{Key: "gh-sec", Ecosystem: "github", URL: srv.URL, RateLimitPerMinute: 6000}}
	ctx := context.Background()

	var rl *RateLimitError
	if _, err := res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "org", Name: "secondary"}); !errors.As(err, &rl) || rl.Registry != "gh-sec" {
		t.Fatalf("expected secondary 403 Retry-After as RateLimitError, got %v", err)
	}
	rl = nil
	if _, err := res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "org", Name: "peel-rl"}); !errors.As(err, &rl) {
		t.Fatalf("peel RateLimitError must propagate instead of returning empty CommitSHA: %v", err)
	}

	if got := CompareKey("v4", "abc123"); got != "v4@abc123" {
		t.Fatalf("CompareKey = %q", got)
	}
	if !betterGitHubTag("v4.10.0", "v4.9.0") {
		t.Fatal("v4.10.0 must beat v4.9.0 semantically")
	}
	if !betterGitHubTag("release-2024-01", "v1.0.0-beta.1") {
		t.Fatal("date tag release-2024-01 must not be treated as a prerelease")
	}
	if !isGitHubPrereleaseTag("v1.0.0-rc.1.2") || isGitHubPrereleaseTag("release-2024-01") {
		t.Fatal("isGitHubPrereleaseTag must handle multi-segment prereleases and date tags")
	}
	if got := pickLatestGitHubTag([]ghTagEntry{{Name: "v2.0.0-rc.1.2"}, {Name: "release-2024-01"}}); got != "release-2024-01" {
		t.Fatalf("pickLatestGitHubTag must agree with betterGitHubTag on date tags vs prereleases: got %q", got)
	}
	// Failed /tags fetch must not leak a refcounted entry in ghTagsMu.
	if _, err := res.Resolve(ctx, regs, Package{Ecosystem: "github", Namespace: "org", Name: "missing-repo"}); err == nil {
		t.Fatal("expected error for missing repo")
	}
	res.mu.Lock()
	muLen := len(res.ghTagsMu)
	res.mu.Unlock()
	if muLen != 0 {
		t.Fatalf("ghTagsMu must reclaim entries when no calls are in flight, got %d", muLen)
	}
}
