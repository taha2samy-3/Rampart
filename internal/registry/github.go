package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var gitSHAPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

// IsGitSHA reports whether v looks like an abbreviated or full Git commit hash (7–40 hex characters). Digits alone are a version, such as
// the date 20240131, unless they are 40.
func IsGitSHA(v string) bool {
	v = strings.TrimSpace(v)
	return gitSHAPattern.MatchString(v) && (len(v) == 40 || strings.ContainsAny(v, "abcdefABCDEF"))
}

// GitHubRef describes what a GitHub Actions commit SHA (or tag) resolves to relative to the latest release/tag.
type GitHubRef struct {
	ResolvedTag   string
	CompareStatus string // identical | behind | ahead | diverged
	BehindBy      *int
	PublishedAt   *time.Time
}

type ghTagEntry struct {
	Name   string
	Commit string
}

const maxGHTagsCacheEntries = 2000

// CompareKey identifies the latest release/tag and its peeled commit SHA so moving/floating tags (e.g. v4)
// are re-compared whenever their target commit changes.
// Keep in sync with the SQL expression in internal/store/package_published.go (UndatedVersions).
func CompareKey(latestTag, latestCommit string) string {
	latestTag = strings.TrimSpace(latestTag)
	latestCommit = strings.ToLower(strings.TrimSpace(latestCommit))
	if latestTag == "" {
		return ""
	}
	if latestCommit != "" {
		return latestTag + "@" + latestCommit
	}
	return latestTag
}

var (
	ghPrereleaseToken = regexp.MustCompile(`(?i)-(alpha|beta|rc|pre|dev|canary|nightly)([._-][0-9a-z]+)*$`)
	ghSemverTag       = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

func isGitHubPrereleaseTag(tag string) bool {
	trimmed := strings.TrimSpace(tag)
	if m := ghSemverTag.FindStringSubmatch(trimmed); m != nil {
		return m[1] != ""
	}
	return ghPrereleaseToken.MatchString(strings.TrimPrefix(strings.TrimPrefix(trimmed, "v"), "V"))
}

type ghTagCache struct {
	tags      []ghTagEntry
	expiresAt time.Time
}

func githubHeaders() map[string]string {
	return map[string]string{
		"X-GitHub-Api-Version": "2022-11-28",
	}
}

func parseRateLimit(h http.Header, regKey, method, rawURL string, status int) error {
	now := time.Now().UTC()
	reset := now.Add(time.Hour)
	if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			reset = now.Add(time.Duration(secs) * time.Second)
		} else if t, err := http.ParseTime(ra); err == nil && t.After(now) {
			reset = t.UTC()
		}
	} else if xs := strings.TrimSpace(h.Get("X-RateLimit-Reset")); xs != "" {
		if epoch, err := strconv.ParseInt(xs, 10, 64); err == nil && epoch > 0 {
			if t := time.Unix(epoch, 0).UTC(); t.After(now) {
				reset = t
			}
		}
	}
	return &RateLimitError{
		Registry: regKey,
		ResetAt:  reset,
		Message:  fmt.Sprintf("%s %s: HTTP %d (rate limited until %s)", method, redact(rawURL), status, reset.Format(time.RFC3339)),
	}
}

func (f *fetcher) withGitHubHeaders() *fetcher {
	cp := *f
	cp.headers = map[string]string{}
	for k, v := range f.headers {
		cp.headers[k] = v
	}
	for k, v := range githubHeaders() {
		cp.headers[k] = v
	}
	return &cp
}

func (f *fetcher) ghRepoURL(p Package) (string, error) {
	if strings.TrimSpace(p.Namespace) == "" || strings.TrimSpace(p.Name) == "" {
		return "", ErrNotFound
	}
	return f.base() + "/repos/" + url.PathEscape(p.Namespace) + "/" + url.PathEscape(p.Name), nil
}

// githubLatest reads GET /repos/{owner}/{repo}/releases/latest (skipping drafts and prereleases), falling back to
// GET /repos/{owner}/{repo}/tags?per_page=100 when a repository has tags without formal GitHub Releases, then peels
// the selected tag to its commit SHA so pinned GitHub Actions SHAs can be compared without guessing.
func githubLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	gf := f.withGitHubHeaders()
	repoURL, err := gf.ghRepoURL(p)
	if err != nil {
		return Latest{}, err
	}

	var rel struct {
		TagName     string    `json:"tag_name"`
		PublishedAt time.Time `json:"published_at"`
		Draft       bool      `json:"draft"`
		Prerelease  bool      `json:"prerelease"`
	}
	err = gf.jsonAccept(ctx, repoURL+"/releases/latest", "application/vnd.github+json", &rel)
	var tag string
	var published *time.Time
	switch {
	case err == nil && strings.TrimSpace(rel.TagName) != "" && !rel.Draft && !rel.Prerelease:
		tag = strings.TrimSpace(rel.TagName)
		if !rel.PublishedAt.IsZero() {
			t := rel.PublishedAt.UTC()
			published = &t
		}
	case err == nil || errors.Is(err, ErrNotFound):
		tags, terr := gf.ghListTags(ctx, p)
		if terr != nil {
			return Latest{}, terr
		}
		tag = pickLatestGitHubTag(tags)
		if tag == "" {
			return Latest{}, ErrNotFound
		}
	default:
		return Latest{}, err
	}

	if f.wait != nil {
		if werr := f.wait(ctx); werr != nil {
			return Latest{}, werr
		}
	}
	commitSHA, perr := gf.ghPeelTagToCommit(ctx, repoURL, tag)
	var rl *RateLimitError
	if errors.As(perr, &rl) {
		return Latest{}, perr
	}
	if published == nil && tag != "" {
		if f.wait != nil {
			if werr := f.wait(ctx); werr != nil {
				return Latest{}, werr
			}
		}
		if t, cerr := gf.ghCommitDate(ctx, repoURL, tag); cerr == nil && !t.IsZero() {
			u := t.UTC()
			published = &u
		}
	}
	return Latest{Version: tag, CommitSHA: commitSHA, Published: published}, nil
}

func (f *fetcher) jsonAccept(ctx context.Context, u, accept string, into any) error {
	body, _, err := f.get(ctx, u, accept)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, into)
}

func (f *fetcher) ghListTags(ctx context.Context, p Package) ([]ghTagEntry, error) {
	key := f.cacheKey("gh", strings.ToLower(p.FullName()))
	var fl *ghTagFlight
	if f.resolver != nil {
		now := f.resolver.clock()
		f.resolver.mu.Lock()
		if c, ok := f.resolver.ghTags[key]; ok && now.Before(c.expiresAt) {
			tags := c.tags
			f.resolver.mu.Unlock()
			return tags, nil
		}
		if f.resolver.ghTagsMu == nil {
			f.resolver.ghTagsMu = map[string]*ghTagFlight{}
		}
		fl = f.resolver.ghTagsMu[key]
		if fl == nil {
			fl = &ghTagFlight{}
			f.resolver.ghTagsMu[key] = fl
		}
		fl.refs++
		f.resolver.mu.Unlock()

		defer func() {
			f.resolver.mu.Lock()
			fl.refs--
			if fl.refs == 0 && f.resolver.ghTagsMu[key] == fl {
				delete(f.resolver.ghTagsMu, key)
			}
			f.resolver.mu.Unlock()
		}()

		fl.mu.Lock()
		defer fl.mu.Unlock()
		now = f.resolver.clock()
		f.resolver.mu.Lock()
		if c, ok := f.resolver.ghTags[key]; ok && now.Before(c.expiresAt) {
			tags := c.tags
			f.resolver.mu.Unlock()
			return tags, nil
		}
		f.resolver.mu.Unlock()
	}
	repoURL, err := f.ghRepoURL(p)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := f.jsonAccept(ctx, repoURL+"/tags?per_page=100", "application/vnd.github+json", &raw); err != nil {
		return nil, err
	}
	out := make([]ghTagEntry, 0, len(raw))
	for _, t := range raw {
		if strings.TrimSpace(t.Name) != "" {
			out = append(out, ghTagEntry{Name: strings.TrimSpace(t.Name), Commit: strings.ToLower(strings.TrimSpace(t.Commit.SHA))})
		}
	}
	if f.resolver != nil {
		ttl := f.reg.CacheValidity
		if ttl <= 0 {
			ttl = time.Hour
		}
		now := f.resolver.clock()
		f.resolver.mu.Lock()
		for k, v := range f.resolver.ghTags {
			if !now.Before(v.expiresAt) {
				delete(f.resolver.ghTags, k)
			}
		}
		if len(f.resolver.ghTags) >= maxGHTagsCacheEntries {
			// Evict oldest-expiring entry without touching in-flight mutex entries (refcounted above).
			oldestKey := ""
			var oldestExp time.Time
			for k, v := range f.resolver.ghTags {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) {
					oldestKey, oldestExp = k, v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(f.resolver.ghTags, oldestKey)
			}
		}
		f.resolver.ghTags[key] = &ghTagCache{tags: out, expiresAt: now.Add(ttl)}
		f.resolver.mu.Unlock()
	}
	return out, nil
}

// pickLatestGitHubTag picks the highest SemVer tag (preferring stable tags over prereleases), else the first tag returned.
func pickLatestGitHubTag(tags []ghTagEntry) string {
	best, bestStable := "", ""
	for _, t := range tags {
		norm := strings.TrimPrefix(t.Name, "v")
		if higher("npm", norm, strings.TrimPrefix(best, "v")) {
			best = t.Name
		}
		if !isGitHubPrereleaseTag(t.Name) && higher("npm", norm, strings.TrimPrefix(bestStable, "v")) {
			bestStable = t.Name
		}
	}
	if v := firstNonEmpty(bestStable, best); v != "" {
		return v
	}
	if len(tags) > 0 {
		return tags[0].Name
	}
	return ""
}

// ghPeelTagToCommit follows GET /git/ref/tags/{tag}, peeling an annotated tag object once to its underlying commit SHA.
func (f *fetcher) ghPeelTagToCommit(ctx context.Context, repoURL, tag string) (string, error) {
	var ref struct {
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		} `json:"object"`
	}
	if err := f.jsonAccept(ctx, repoURL+"/git/ref/tags/"+url.PathEscape(tag), "application/vnd.github+json", &ref); err != nil {
		return "", err
	}
	if ref.Object.Type == "commit" {
		return strings.ToLower(ref.Object.SHA), nil
	}
	if ref.Object.Type == "tag" && ref.Object.SHA != "" {
		if f.wait != nil {
			if werr := f.wait(ctx); werr != nil {
				return "", werr
			}
		}
		var obj struct {
			Object struct {
				SHA  string `json:"sha"`
				Type string `json:"type"`
			} `json:"object"`
		}
		if err := f.jsonAccept(ctx, repoURL+"/git/tags/"+url.PathEscape(ref.Object.SHA), "application/vnd.github+json", &obj); err != nil {
			return "", err
		}
		if obj.Object.SHA != "" {
			return strings.ToLower(obj.Object.SHA), nil
		}
	}
	return "", ErrNotFound
}

func (f *fetcher) ghCommitDate(ctx context.Context, repoURL, ref string) (time.Time, error) {
	var doc struct {
		Commit struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
			Author struct {
				Date time.Time `json:"date"`
			} `json:"author"`
		} `json:"commit"`
	}
	if err := f.jsonAccept(ctx, repoURL+"/commits/"+url.PathEscape(ref), "application/vnd.github+json", &doc); err != nil {
		return time.Time{}, err
	}
	if !doc.Commit.Committer.Date.IsZero() {
		return doc.Commit.Committer.Date.UTC(), nil
	}
	return doc.Commit.Author.Date.UTC(), nil
}

func githubPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	gf := f.withGitHubHeaders()
	repoURL, err := gf.ghRepoURL(p)
	if err != nil {
		return time.Time{}, err
	}
	t, err := gf.ghCommitDate(ctx, repoURL, version)
	if err != nil {
		return time.Time{}, err
	}
	return found(t)
}

// ResolveGitHubRef resolves an installed GitHub Actions commit SHA (or tag) against latestTag and latestCommit.
// Fast path: when installedSHA is a prefix of latestCommit, no API call is made and it returns identical (behind_by = 0).
// Otherwise it checks cached /tags for a tag whose commit matches the SHA and calls /compare/{sha}...{latestTag}.
func (r *Resolver) ResolveGitHubRef(ctx context.Context, hc *http.Client, regs []Registry, p Package, installed, latestTag, latestCommit string) (GitHubRef, error) {
	installed = strings.TrimSpace(installed)
	if p.Ecosystem != "github" || !IsGitSHA(installed) {
		return GitHubRef{}, nil
	}
	shaLow := strings.ToLower(installed)
	if latestCommit != "" && strings.HasPrefix(strings.ToLower(latestCommit), shaLow) {
		zero := 0
		return GitHubRef{ResolvedTag: latestTag, CompareStatus: "identical", BehindBy: &zero}, nil
	}
	eligible := Eligible(regs, p)
	if len(eligible) == 0 {
		return GitHubRef{}, fmt.Errorf("no github registry may be asked about %s", p.FullName())
	}

	var errs []error
	for _, reg := range eligible {
		l := r.limiter(reg)
		if err := l.Wait(ctx); err != nil {
			return GitHubRef{}, err
		}
		gf := (&fetcher{http: hc, reg: reg, resolver: r, wait: l.Wait}).withGitHubHeaders()
		repoURL, err := gf.ghRepoURL(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out := GitHubRef{}
		if tags, terr := gf.ghListTags(ctx, p); terr == nil {
			var matchTag string
			for _, t := range tags {
				if strings.HasPrefix(t.Commit, shaLow) {
					if betterGitHubTag(t.Name, matchTag) {
						matchTag = t.Name
					}
				}
			}
			out.ResolvedTag = matchTag
		} else if !errors.Is(terr, ErrNotFound) {
			var rl *RateLimitError
			if errors.As(terr, &rl) {
				return out, terr
			}
			errs = append(errs, fmt.Errorf("%s: %w", reg.Key, terr))
		}

		compareTarget := latestCommit
		if compareTarget == "" {
			compareTarget = latestTag
		}
		if compareTarget != "" {
			if err := l.Wait(ctx); err != nil {
				return out, err
			}
			var cmp struct {
				Status     string `json:"status"`
				BehindBy   int    `json:"behind_by"`
				AheadBy    int    `json:"ahead_by"`
				BaseCommit struct {
					Commit struct {
						Committer struct {
							Date time.Time `json:"date"`
						} `json:"committer"`
					} `json:"commit"`
				} `json:"base_commit"`
			}
			err := gf.jsonAccept(ctx, repoURL+"/compare/"+url.PathEscape(installed)+"..."+url.PathEscape(compareTarget), "application/vnd.github+json", &cmp)
			if err == nil {
				// GitHub compare returns status from base->head: if head (latestTag) is "ahead" of base (installed),
				// then installed is "behind" latestTag by ahead_by commits.
				switch cmp.Status {
				case "identical":
					zero := 0
					out.CompareStatus, out.BehindBy = "identical", &zero
				case "ahead":
					n := cmp.AheadBy
					out.CompareStatus, out.BehindBy = "behind", &n
				case "behind":
					out.CompareStatus = "ahead"
				case "diverged":
					out.CompareStatus = "diverged"
				}
				if !cmp.BaseCommit.Commit.Committer.Date.IsZero() {
					t := cmp.BaseCommit.Commit.Committer.Date.UTC()
					out.PublishedAt = &t
				}
			} else if !errors.Is(err, ErrNotFound) {
				var rl *RateLimitError
				if errors.As(err, &rl) {
					return out, err
				}
				errs = append(errs, fmt.Errorf("%s: %w", reg.Key, err))
			}
		}
		if out.PublishedAt == nil {
			if err := l.Wait(ctx); err != nil {
				return out, err
			}
			if t, cerr := gf.ghCommitDate(ctx, repoURL, installed); cerr == nil && !t.IsZero() {
				u := t.UTC()
				out.PublishedAt = &u
			}
		}
		if out.ResolvedTag != "" || out.CompareStatus != "" || out.PublishedAt != nil {
			return out, nil
		}
	}
	return GitHubRef{}, errors.Join(errs...)
}

// betterGitHubTag prefers stable tags over prereleases, then higher SemVer (e.g. v4.10.0 over v4.9.0),
// and finally the more specific (longer) tag name (e.g. v4.1.0 over floating v4).
func betterGitHubTag(candidate, current string) bool {
	if current == "" {
		return true
	}
	candPre := isGitHubPrereleaseTag(candidate)
	curPre := isGitHubPrereleaseTag(current)
	if candPre != curPre {
		return !candPre
	}
	candVer := strings.TrimPrefix(candidate, "v")
	curVer := strings.TrimPrefix(current, "v")
	if higher("npm", candVer, curVer) {
		return true
	}
	if higher("npm", curVer, candVer) {
		return false
	}
	return len(candidate) > len(current)
}
