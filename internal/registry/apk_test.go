package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func buildAPKIndexTarGz(t *testing.T, apkIndex string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: "APKINDEX",
		Mode: 0644,
		Size: int64(len(apkIndex)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(apkIndex)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAPK_WolfiAndChainguardLatestPublishedAndCache(t *testing.T) {
	wolfiIndex := strings.Join([]string{
		"C:Q1abc",
		"P:busybox",
		"V:1.36.1-r19",
		"t:1710000000",
		"",
		"P:busybox",
		"V:1.37.0-r2",
		"t:1730000000",
		"",
		"P:busybox",
		"V:1.37.0-r1",
		"t:1720000000",
		"",
		"P:openssl",
		"V:3.4.0-r0",
		"t:1731000000",
		"",
	}, "\n")
	cgrIndex := strings.Join([]string{
		"P:openssl",
		"V:3.4.1-r1",
		"t:1732000000",
		"",
		"P:openssl",
		"V:3.4.1-r0",
		"t:1731500000",
		"",
	}, "\n")

	wolfiGZ := buildAPKIndexTarGz(t, wolfiIndex)
	cgrGZ := buildAPKIndexTarGz(t, cgrIndex)

	var wolfiHits, cgrHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wolfi/x86_64/APKINDEX.tar.gz":
			wolfiHits.Add(1)
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(wolfiGZ)
		case "/cgr/x86_64/APKINDEX.tar.gz":
			cgrHits.Add(1)
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(cgrGZ)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := NewResolver()
	regs := []Registry{
		{Key: "cluster/wolfi", Ecosystem: "wolfi", URL: srv.URL + "/wolfi", CacheValidity: time.Hour, RateLimitPerMinute: 6000},
		{Key: "cluster/cgr", Ecosystem: "chainguard", URL: srv.URL + "/cgr", CacheValidity: time.Hour, RateLimitPerMinute: 6000},
	}
	ctx := context.Background()

	got, err := res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "wolfi", Namespace: "wolfi", Name: "busybox"})
	if err != nil {
		t.Fatalf("wolfi busybox: %v", err)
	}
	if got.Version != "1.37.0-r2" || got.Registry != "cluster/wolfi" || got.Published == nil || got.Published.Unix() != 1730000000 {
		t.Fatalf("wolfi busybox got %+v", got)
	}

	got, err = res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "wolfi", Namespace: "wolfi", Name: "openssl"})
	if err != nil {
		t.Fatalf("wolfi openssl: %v", err)
	}
	if got.Version != "3.4.0-r0" {
		t.Fatalf("wolfi openssl got %+v", got)
	}

	dates, err := res.Published(ctx, srv.Client(), regs, Package{Ecosystem: "wolfi", Namespace: "wolfi", Name: "busybox"}, []string{"1.37.0-r2", "1.36.1-r19"})
	if err != nil || dates["1.37.0-r2"].Unix() != 1730000000 || !dates["1.36.1-r19"].IsZero() {
		t.Fatalf("wolfi apkPublished: dates=%v err=%v", dates, err)
	}
	if wolfiHits.Load() != 1 {
		t.Fatalf("expected 1 cached wolfi APKINDEX download, got %d", wolfiHits.Load())
	}

	if _, err := res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "wolfi", Namespace: "wolfi", Name: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing wolfi package: want ErrNotFound, got %v", err)
	}

	got, err = res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "chainguard", Namespace: "chainguard", Name: "openssl"})
	if err != nil {
		t.Fatalf("chainguard openssl: %v", err)
	}
	if got.Version != "3.4.1-r1" || got.Registry != "cluster/cgr" || got.Published == nil || got.Published.Unix() != 1732000000 {
		t.Fatalf("chainguard openssl got %+v", got)
	}
	if cgrHits.Load() != 1 {
		t.Fatalf("expected 1 cached chainguard APKINDEX download, got %d", cgrHits.Load())
	}
}

func TestAPK_RejectsOversizedAndMalformedIndex(t *testing.T) {
	big := strings.Repeat("P:busybox\nV:1.0.0-r0\n\n", 100)
	gz := buildAPKIndexTarGz(t, big)
	if _, err := parseAPKIndexTarGzWithLimit(gz, "wolfi", 256); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected uncompressed size guard error, got %v", err)
	}

	var emptyBuf bytes.Buffer
	gw := gzip.NewWriter(&emptyBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "DESCRIPTION", Mode: 0644, Size: 2})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.Close()
	_ = gw.Close()
	if _, err := parseAPKIndexTarGz(emptyBuf.Bytes(), "wolfi"); err == nil || !strings.Contains(err.Error(), "no APKINDEX") {
		t.Fatalf("expected missing APKINDEX error, got %v", err)
	}
}

func TestAPK_ArchRoutingNegativeCacheAndScannerError(t *testing.T) {
	armIndex := buildAPKIndexTarGz(t, "P:openssl\nV:3.5.0-r0\nt:1733000000\n\n")
	var armHits, brokenHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgr/aarch64/APKINDEX.tar.gz":
			armHits.Add(1)
			_, _ = w.Write(armIndex)
		case "/broken/x86_64/APKINDEX.tar.gz":
			brokenHits.Add(1)
			w.WriteHeader(http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := NewResolver()
	regs := []Registry{
		{Key: "cgr", Ecosystem: "chainguard", URL: srv.URL + "/cgr", CacheValidity: time.Hour, RateLimitPerMinute: 6000},
		{Key: "broken", Ecosystem: "wolfi", URL: srv.URL + "/broken", CacheValidity: time.Hour, RateLimitPerMinute: 6000},
	}
	ctx := context.Background()

	got, err := res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "chainguard", Namespace: "chainguard", Name: "openssl", Arch: "aarch64"})
	if err != nil || got.Version != "3.5.0-r0" || armHits.Load() != 1 {
		t.Fatalf("aarch64 index: got=%+v err=%v hits=%d", got, err, armHits.Load())
	}

	// Failed index fetch is negatively cached briefly so a sweep does not re-download it per package.
	_, _ = res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "wolfi", Namespace: "wolfi", Name: "a"})
	_, _ = res.ResolveWith(ctx, srv.Client(), regs, Package{Ecosystem: "wolfi", Namespace: "wolfi", Name: "b"})
	if brokenHits.Load() != 1 {
		t.Fatalf("expected failed APKINDEX to be negatively cached (1 hit), got %d", brokenHits.Load())
	}

	// Context cancellation must not poison the negative cache for subsequent callers.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := res.ResolveWith(canceledCtx, srv.Client(), regs, Package{Ecosystem: "chainguard", Namespace: "chainguard", Name: "openssl", Arch: "x86_64"}); err == nil {
		t.Fatal("expected error with canceled context")
	}
	res.mu.Lock()
	_, poisoned := res.apkCache["cgr\x00x86_64"]
	res.mu.Unlock()
	if poisoned {
		t.Fatal("canceled context must not populate apkCache")
	}

	// Oversized line triggers bufio.Scanner error rather than silently caching a truncated index.
	oversized := "P:busybox\nV:" + strings.Repeat("1", 4*1024*1024+16) + "\n\n"
	if _, err := parseAPKIndex(strings.NewReader(oversized), "wolfi"); err == nil {
		t.Fatal("expected scanner error for oversized APKINDEX line")
	}
}
