package registry

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAPKArch          = "x86_64"
	apkNegativeTTL          = 5 * time.Minute
	maxAPKIndexCompressed   = 64 << 20  // 64 MiB compressed APKINDEX.tar.gz cap
	maxAPKIndexUncompressed = 128 << 20 // 128 MiB decompressed APKINDEX cap (zip-bomb guard)
)

func normalizeAPKArch(raw string) string {
	a := strings.ToLower(strings.TrimSpace(raw))
	if a == "" {
		return ""
	}
	if a == "arm64" {
		return "aarch64"
	}
	for _, r := range a {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return ""
		}
	}
	return a
}

type apkIndexEntry struct {
	Version   string
	Published *time.Time
}

type apkIndexCache struct {
	entries   map[string]apkIndexEntry
	err       error
	expiresAt time.Time
}

// apkLatest reads the highest version of p.Name from the cached <base>/<arch>/APKINDEX.tar.gz (Wolfi or Chainguard).
func apkLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	arch := p.Arch
	if arch == "" {
		arch = defaultAPKArch
	}
	entries, err := f.apkIndex(ctx, p.Ecosystem, arch)
	if err != nil {
		return Latest{}, err
	}
	e, ok := entries[p.Name]
	if !ok || e.Version == "" {
		return Latest{}, ErrNotFound
	}
	return Latest{Version: e.Version, Published: e.Published}, nil
}

// apkPublished returns the build timestamp recorded for the latest entry when it matches version (0 extra HTTP calls).
func apkPublished(ctx context.Context, f *fetcher, p Package, versions []string) (map[string]time.Time, error) {
	arch := p.Arch
	if arch == "" {
		arch = defaultAPKArch
	}
	entries, err := f.apkIndex(ctx, p.Ecosystem, arch)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	e, ok := entries[p.Name]
	if !ok || e.Published == nil {
		return out, nil
	}
	for _, v := range versions {
		if v == e.Version {
			out[v] = e.Published.UTC()
		}
	}
	return out, nil
}

func (f *fetcher) apkIndex(ctx context.Context, ecosystem, arch string) (map[string]apkIndexEntry, error) {
	arch = normalizeAPKArch(arch)
	if arch == "" {
		arch = defaultAPKArch
	}
	key := f.reg.Key + "\x00" + arch
	if f.resolver != nil {
		now := f.resolver.clock()
		f.resolver.mu.Lock()
		if c, ok := f.resolver.apkCache[key]; ok && now.Before(c.expiresAt) {
			f.resolver.mu.Unlock()
			return c.entries, c.err
		}
		lk := f.resolver.apkMu[key]
		if lk == nil {
			lk = &sync.Mutex{}
			f.resolver.apkMu[key] = lk
		}
		f.resolver.mu.Unlock()

		lk.Lock()
		defer lk.Unlock()
		// Double-check after acquiring per-index flight lock.
		now = f.resolver.clock()
		f.resolver.mu.Lock()
		if c, ok := f.resolver.apkCache[key]; ok && now.Before(c.expiresAt) {
			f.resolver.mu.Unlock()
			return c.entries, c.err
		}
		f.resolver.mu.Unlock()
	}

	body, _, err := f.getLimit(ctx, f.base()+"/"+arch+"/APKINDEX.tar.gz", "application/gzip, application/octet-stream", maxAPKIndexCompressed)
	var entries map[string]apkIndexEntry
	if err == nil {
		entries, err = parseAPKIndexTarGz(body, ecosystem)
	}
	// Never cache context cancellations/deadlines as an upstream failure.
	if f.resolver != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		ttl := f.reg.CacheValidity
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		if err != nil {
			ttl = apkNegativeTTL
		}
		f.resolver.mu.Lock()
		f.resolver.apkCache[key] = &apkIndexCache{entries: entries, err: err, expiresAt: f.resolver.clock().Add(ttl)}
		f.resolver.mu.Unlock()
	}
	return entries, err
}

func parseAPKIndexTarGz(data []byte, ecosystem string) (map[string]apkIndexEntry, error) {
	return parseAPKIndexTarGzWithLimit(data, ecosystem, maxAPKIndexUncompressed)
}

func parseAPKIndexTarGzWithLimit(data []byte, ecosystem string, maxUncompressed int64) (map[string]apkIndexEntry, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()

	lr := &io.LimitedReader{R: gz, N: maxUncompressed + 1}
	tr := tar.NewReader(lr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("APKINDEX.tar.gz has no APKINDEX file")
		}
		if err != nil {
			if lr.N == 0 {
				return nil, errors.New("APKINDEX exceeds maximum allowed uncompressed size")
			}
			return nil, err
		}
		if hdr.Name != "APKINDEX" && !strings.HasSuffix(hdr.Name, "/APKINDEX") {
			continue
		}
		if hdr.Size > maxUncompressed {
			return nil, errors.New("APKINDEX exceeds maximum allowed uncompressed size")
		}
		raw, err := io.ReadAll(io.LimitReader(tr, maxUncompressed+1))
		if int64(len(raw)) > maxUncompressed || (err != nil && lr.N == 0) {
			return nil, errors.New("APKINDEX exceeds maximum allowed uncompressed size")
		}
		if err != nil {
			return nil, err
		}
		return parseAPKIndex(bytes.NewReader(raw), ecosystem)
	}
}

func parseAPKIndex(r io.Reader, ecosystem string) (map[string]apkIndexEntry, error) {
	semEco := "Wolfi"
	if ecosystem == "chainguard" {
		semEco = "Chainguard"
	}
	out := map[string]apkIndexEntry{}
	var pkg, ver string
	var ts int64
	flush := func() {
		if pkg == "" || ver == "" {
			pkg, ver, ts = "", "", 0
			return
		}
		cur, exists := out[pkg]
		if !exists || higher(semEco, ver, cur.Version) {
			e := apkIndexEntry{Version: ver}
			if ts > 0 {
				t := time.Unix(ts, 0).UTC()
				e.Published = &t
			}
			out[pkg] = e
		}
		pkg, ver, ts = "", "", 0
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "P:"):
			pkg = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "V:"):
			ver = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "t:"):
			ts, _ = strconv.ParseInt(strings.TrimSpace(line[2:]), 10, 64)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}
