package query

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rampart/internal/domain"
	"rampart/internal/enrich"
)

// FeedItemResponse represents one threat intelligence feed and its live status.
type FeedItemResponse struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Category    string `json:"category"`
	Description string `json:"description"`
	URL         string `json:"url"`
	rawURL      string
	IsMirror    bool   `json:"is_mirror"`
	Enabled     bool   `json:"enabled"`
	// DisabledReason says why a feed that is not enabled is not run: switched_off (the ClusterFeed says so), egress_denied
	// (egress is deny and it has no mirror address), no_ecosystem (OSV needs one), server_disabled (the server's own
	// configuration). Empty when the feed runs.
	DisabledReason string     `json:"disabled_reason,omitempty"`
	Status         string     `json:"status"` // success | syncing | queued | idle | error | disabled
	Records        int64      `json:"records"`
	LastSync       *time.Time `json:"last_sync,omitempty"`
	Error          *string    `json:"error,omitempty"`
	// QueuePosition is the feed's place among those waiting in the round that runs: 1 is the next one.
	QueuePosition *int `json:"queue_position,omitempty"`
	// StartedAt is when the sync that runs now began.
	StartedAt *time.Time `json:"started_at,omitempty"`
	// Progress is how far the sync that runs now is. A feed that is one small file has none.
	Progress *domain.FeedProgress `json:"progress,omitempty"`
	// LastAttempt is when the newest sync ended, well or badly; LastSync is the last one that ended well.
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	// DurationMs is how long the last sync that ended well took.
	DurationMs *int64 `json:"duration_ms,omitempty"`
	// NextSync is when the feed is due again. A feed whose last sync failed is tried at the next look of the scheduler.
	NextSync    *time.Time `json:"next_sync,omitempty"`
	License     string     `json:"license,omitempty"`
	Attribution string     `json:"attribution,omitempty"`
	// Ecosystems are the package ecosystems that the OSV feed reads (D259). The built-in matcher compares no package of another.
	Ecosystems []FeedEcosystem `json:"ecosystems,omitempty"`
}

// FeedEcosystem is one ecosystem of the OSV feed. Loaded is false until its archive was read once.
type FeedEcosystem struct {
	Name    string `json:"name"`
	Loaded  bool   `json:"loaded"`
	Records int    `json:"records"`
}

// FeedsListResponse is the payload for GET /api/v1/feeds.
type FeedsListResponse struct {
	Mirror *domain.FeedMirrorSpec `json:"mirror,omitempty"`
	Items  []FeedItemResponse     `json:"items"`
	// IntervalSeconds is how often a feed is synced, and RetrySeconds how soon one that failed is tried again. Both are
	// absent on a server that does not sync feeds.
	IntervalSeconds int64 `json:"interval_seconds,omitempty"`
	RetrySeconds    int64 `json:"retry_seconds,omitempty"`
}

// FeedTestResult represents the real-time connectivity status of an upstream feed.
type FeedTestResult struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	Reachable  bool   `json:"reachable"`
	StatusCode int    `json:"status_code"`
	LatencyMs  int64  `json:"latency_ms"`
	Message    string `json:"message"`
	Error      string `json:"error,omitempty"`
}

// FeedTestConnectionResponse is the payload returned by POST /api/v1/feeds/test-connection.
type FeedTestConnectionResponse struct {
	TestedAt time.Time        `json:"tested_at"`
	Results  []FeedTestResult `json:"results"`
}

// FeedSyncResponse represents the response when an on-demand feed synchronization is triggered.
type FeedSyncResponse struct {
	Status    string    `json:"status"` // started | completed
	Feed      string    `json:"feed"`   // "all" or specific feed name
	Message   string    `json:"message"`
	StartedAt time.Time `json:"started_at"`
}

const (
	defaultKEVURL  = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
	defaultEPSSURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	defaultNVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	defaultOSVURL  = "https://osv-vulnerabilities.storage.googleapis.com"

	defaultVulnrichmentURL = "https://github.com/cisagov/vulnrichment/archive/refs/heads/develop.zip"
	defaultExploitDBURL    = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
	defaultMetasploitURL   = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
	defaultEUVDURL         = "https://euvdservices.enisa.europa.eu"
	defaultVulnCheckURL    = "https://api.vulncheck.com"
)

// handleListFeeds handles GET /api/v1/feeds (docs/16 D86, D88).
// Returns the active ClusterFeedMirror configuration and the synchronization state of all feeds.
func (a *API) handleListFeeds(w http.ResponseWriter, r *http.Request) {
	if _, err := a.resolveTenant(r); err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}

	mirror, items, err := a.getFeedItemsAndMirror(r.Context())
	if err != nil {
		internalProblem(w, r, "The feeds could not be read", err)
		return
	}

	// Any signed-in user reads this page. Where a token is read from is a fact about the server, so it is not sent.
	res := FeedsListResponse{Mirror: mirror.Redacted(), Items: items}
	if sch, ok := a.feedSync.(FeedScheduled); ok {
		every, retry := sch.Schedule()
		res.IntervalSeconds, res.RetrySeconds = int64(every/time.Second), int64(retry/time.Second)
	}
	writeJSON(w, http.StatusOK, res)
}

// handleTestFeedsConnection performs live reachability probes against upstream threat intelligence endpoints.
//
// It makes the server call the feed addresses, which are the platform's and not the caller's, so it is for an
// administrator, as the sync is; a viewer of any tenant could otherwise use it to probe the networks the server sees.
func (a *API) handleTestFeedsConnection(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.requireRole(w, r, domain.PermSyncFeeds); !ok {
		return
	}

	requestedFeed := strings.TrimSpace(r.URL.Query().Get("feed"))
	if requestedFeed == "" && r.Method == http.MethodPost {
		var req struct {
			Feed string `json:"feed"`
		}
		raw, rerr := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if rerr != nil {
			problem(w, http.StatusBadRequest, "validation", "Could not read request body")
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if jerr := json.Unmarshal(raw, &req); jerr != nil {
				problem(w, http.StatusBadRequest, "validation", "Invalid JSON body")
				return
			}
			requestedFeed = strings.TrimSpace(req.Feed)
		}
	}

	_, items, err := a.getFeedItemsAndMirror(r.Context())
	if err != nil {
		internalProblem(w, r, "The feeds could not be read", err)
		return
	}

	var results []FeedTestResult
	for _, it := range items {
		if requestedFeed != "" && it.Name != requestedFeed {
			continue
		}
		if !it.Enabled {
			results = append(results, FeedTestResult{
				Name:       it.Name,
				URL:        it.URL,
				Reachable:  false,
				StatusCode: 0,
				LatencyMs:  0,
				Message:    "Feed is disabled (air-gapped / egress deny policy)",
			})
			continue
		}
		results = append(results, probeFeedURL(r.Context(), a.feedProbeClient(), it.Name, firstNonEmptyStr(it.rawURL, it.URL)))
	}

	if requestedFeed != "" && len(results) == 0 {
		problem(w, http.StatusNotFound, "not-found", "Feed "+requestedFeed+" not found")
		return
	}

	writeJSON(w, http.StatusOK, FeedTestConnectionResponse{
		TestedAt: time.Now().UTC(),
		Results:  results,
	})
}

// FeedSyncer starts an on-demand sync. The implementation runs with the system role (enrich.OnDemand).
type FeedSyncer interface {
	Start(ctx context.Context, feed string, names []string) error
}

// FeedExplainer says why the server's configuration does not run a feed ("" when it does). enrich.OnDemand implements it.
type FeedExplainer interface {
	Why(ctx context.Context, feed string) string
}

// FeedEcosystems says which OSV ecosystems a round reads. enrich.OnDemand implements it.
type FeedEcosystems interface {
	Ecosystems(ctx context.Context) []string
}

// FeedScheduled says how often a feed is synced and how soon one that failed is tried again. enrich.OnDemand implements it.
type FeedScheduled interface {
	Schedule() (every, retry time.Duration)
}

// SetFeedSyncer wires the on-demand sync. Without it (no database.systemUrl, or feeds off) the sync button answers 501.
func (a *API) SetFeedSyncer(f FeedSyncer) { a.feedSync = f }

// defaultFeedSyncCooldown is how soon a feed that was synced may be asked for again: the feeds are global, and each sync is traffic to a public
// source and work on every tenant's findings (D125).
const defaultFeedSyncCooldown = 5 * time.Minute

// SetFeedSyncCooldown overrides the cooldown of a feed (0 disables, used by tests).
func (a *API) SetFeedSyncCooldown(d time.Duration) {
	a.feedSyncMu.Lock()
	a.feedCooldown = d
	a.feedCooldownSet = true
	a.feedSyncMu.Unlock()
}

func (a *API) effectiveFeedSyncCooldown() time.Duration {
	if a.feedCooldownSet {
		return a.feedCooldown
	}
	return defaultFeedSyncCooldown
}

// handleSyncFeeds handles POST /api/v1/feeds/sync[?feed=name]: starts a sync of one feed or of all that are on. It
// answers 202 once the feeds are marked "syncing"; GET /api/v1/feeds then shows the state until it ends.
// A feed that was synced in the last 5 minutes is not synced again (feedSyncWait); of a request for all, it is left out.
func (a *API) handleSyncFeeds(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.requireRole(w, r, domain.PermSyncFeeds); !ok { // the feeds are global: one tenant's click syncs for all
		return
	}
	requestedFeed := strings.TrimSpace(r.URL.Query().Get("feed"))
	if requestedFeed == "" && r.Method == http.MethodPost {
		var req struct {
			Feed string `json:"feed"`
		}
		raw, rerr := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if rerr != nil {
			problem(w, http.StatusBadRequest, "validation", "Could not read request body")
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if jerr := json.Unmarshal(raw, &req); jerr != nil {
				problem(w, http.StatusBadRequest, "validation", "Invalid JSON body")
				return
			}
			requestedFeed = strings.TrimSpace(req.Feed)
		}
	}
	if a.feedSync == nil {
		problem(w, http.StatusNotImplemented, "unsupported", "This server cannot sync feeds: it needs feeds.enabled and database.systemUrl")
		return
	}
	_, items, err := a.getFeedItemsAndMirror(r.Context())
	if err != nil {
		internalProblem(w, r, "The feeds could not be read", err)
		return
	}
	var names []string
	for _, it := range items {
		if !it.Enabled {
			if it.Name == requestedFeed {
				problem(w, http.StatusConflict, "feed-disabled", feedOffMessage(requestedFeed, it.DisabledReason))
				return
			}
			continue
		}
		names = append(names, it.Name)
	}
	if requestedFeed != "" && !containsStr(names, requestedFeed) {
		problem(w, http.StatusNotFound, "not-found", "Feed "+requestedFeed+" not found")
		return
	}
	// Two requests at once are the syncer's to tell apart: it holds a lock in the database, so the second one is answered "running".
	now := time.Now().UTC()
	cooldown := a.effectiveFeedSyncCooldown()
	var due, fresh []string
	var wait time.Duration // until the first of the fresh ones may be synced again
	for _, it := range items {
		if !containsStr(names, it.Name) || (requestedFeed != "" && it.Name != requestedFeed) {
			continue
		}
		if w := feedSyncWait(it, now, cooldown); w > 0 {
			fresh = append(fresh, it.DisplayName)
			if wait == 0 || w < wait {
				wait = w
			}
			continue
		}
		due = append(due, it.Name)
	}
	if len(due) == 0 && len(fresh) > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		problem(w, http.StatusTooManyRequests, "rate-limited", fmt.Sprintf("Synced a moment ago: %s. Try again in %s", strings.Join(fresh, ", "), wait.Round(time.Second)))
		return
	}
	if err := a.feedSync.Start(r.Context(), requestedFeed, due); err != nil {
		if errors.Is(err, enrich.ErrFeedOff) {
			problem(w, http.StatusConflict, "feed-off", feedOffMessage(requestedFeed, enrich.FeedOffServerConfig))
			return
		}
		if errors.Is(err, enrich.ErrSyncBusy) {
			problem(w, http.StatusConflict, "sync-running", "A feed sync is already running; its progress is in the table")
			return
		}
		internalProblem(w, r, "The sync could not be started", err)
		return
	}
	target := "all"
	if requestedFeed != "" {
		target = requestedFeed
	}
	msg := "Sync started"
	if len(fresh) > 0 {
		msg += ". Left out, because they were synced a moment ago: " + strings.Join(fresh, ", ")
	}
	writeJSON(w, http.StatusAccepted, FeedSyncResponse{Status: "started", Feed: target, Message: msg, StartedAt: now})
}

// failedFeedSyncCooldown is how soon a feed whose sync failed may be asked for again: a person who mended the cause need not wait for
// the time that a good sync asks for.
const failedFeedSyncCooldown = 30 * time.Second

// feedSyncWait is how long the feed may not be synced again; zero or less when it may. It reads what the database says of the newest
// sync, so every replica gives the same answer, a scheduled sync counts, and one feed says nothing about another (D271).
func feedSyncWait(it FeedItemResponse, now time.Time, cooldown time.Duration) time.Duration {
	at := it.LastSync
	if it.Status == "error" {
		at, cooldown = it.LastAttempt, min(cooldown, failedFeedSyncCooldown)
	}
	if at == nil || cooldown <= 0 {
		return 0
	}
	return cooldown - now.Sub(*at)
}

func (a *API) getFeedItemsAndMirror(ctx context.Context) (*domain.FeedMirrorSpec, []FeedItemResponse, error) {
	mirror, err := a.store.GetClusterFeedMirror(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("getting cluster feed mirror: %w", err)
	}

	states, err := a.store.ListFeedStates(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("listing feed states: %w", err)
	}

	stateMap := make(map[string]domain.FeedState, len(states))
	for _, st := range states {
		stateMap[st.Feed] = st
	}

	isDeny := mirror != nil && mirror.Egress == "deny"
	explainer, _ := a.feedSync.(FeedExplainer)

	// why is the reason a built-in feed is not run: the ClusterFeed's own switch first, then the egress rule, then what only
	// the server's configuration decides (NVD switched off, OSV with no ecosystem).
	why := func(name, mirrorURL string, enabled *bool) string {
		switch {
		case !domain.On(enabled):
			return enrich.FeedOffSwitched
		case isDeny && mirrorURL == "":
			return enrich.FeedOffEgress
		case explainer != nil:
			return explainer.Why(ctx, name)
		}
		return ""
	}
	// source reads the address and the switch of a built-in feed from the ClusterFeed.
	source := func(src *domain.FeedMirrorSource) (url string, enabled *bool) {
		if src != nil {
			return src.URL, src.Enabled
		}
		return "", nil
	}
	pick := func(url, fallback string) (string, bool) {
		if url != "" {
			return url, true
		}
		return fallback, false
	}

	items := make([]FeedItemResponse, 0, 8)

	kevMirror, kevOn := source(mirrorKEV(mirror))
	kevURL, kevIsMirror := pick(kevMirror, defaultKEVURL)
	items = append(items, buildFeedItem("cisa_kev", "CISA KEV", "Threat Intelligence",
		"Known Exploited Vulnerabilities catalog published by CISA tracking actively exploited CVEs.",
		kevURL, kevIsMirror, why("cisa_kev", kevMirror, kevOn), stateMap["cisa_kev"]))

	epssMirror, epssOn := source(mirrorEPSS(mirror))
	epssURL, epssIsMirror := pick(epssMirror, defaultEPSSURL)
	items = append(items, buildFeedItem("first_epss", "FIRST EPSS", "Exploit Prediction",
		"Exploit Prediction Scoring System probabilities estimating likelihood of active exploitation.",
		epssURL, epssIsMirror, why("first_epss", epssMirror, epssOn), stateMap["first_epss"]))

	var nvdMirror string
	var nvdOn *bool
	if mirror != nil {
		if mirror.NVD != nil {
			nvdMirror = mirror.NVD.URL
		}
		on := mirror.NVD.On() // opt-in: an absent block is off
		nvdOn = &on
	}
	nvdURL, nvdIsMirror := pick(nvdMirror, defaultNVDURL)
	items = append(items, buildFeedItem("nvd", "NVD (National Vulnerability Database)", "Vulnerability Database",
		"NIST National Vulnerability Database CVE records, CVSS severity metrics, and CWE mappings.",
		nvdURL, nvdIsMirror, why("nvd", nvdMirror, nvdOn), stateMap["nvd"]))

	var osvMirror string
	var osvOn *bool
	if mirror != nil && mirror.OSV != nil {
		osvMirror, osvOn = mirror.OSV.URL, mirror.OSV.Enabled
	}
	osvURL, osvIsMirror := pick(osvMirror, defaultOSVURL)
	items = append(items, buildFeedItem("osv", "OSV (Open Source Vulnerabilities)", "Package Advisories",
		"Open Source Vulnerabilities database covering open-source package registries and ecosystems.",
		osvURL, osvIsMirror, why("osv", osvMirror, osvOn), stateMap["osv"]))
	if osv := &items[len(items)-1]; osv.Enabled {
		var names []string
		if fe, ok := a.feedSync.(FeedEcosystems); ok {
			names = fe.Ecosystems(ctx)
		} else if mirror != nil && mirror.OSV != nil {
			names = mirror.OSV.Ecosystems // this server does not sync, another one does
		}
		records, _ := enrich.OSVProgress(stateMap["osv"].Cursor)
		for _, name := range names {
			n, loaded := records[name]
			osv.Ecosystems = append(osv.Ecosystems, FeedEcosystem{Name: name, Loaded: loaded, Records: n})
		}
	}

	// 2. Optional sources declared in mirror
	if mirror != nil {
		if mirror.Vulnrichment != nil {
			u := mirror.Vulnrichment.URL
			if u == "" {
				u = defaultVulnrichmentURL
			}
			items = append(items, buildFeedItem("vulnrichment", "CISA Vulnrichment (ADP)", "Threat Intelligence",
				"CISA Authorized Data Publisher enriched CVE data, SSVC assessments, and missing CVSS scores.",
				u, mirror.Vulnrichment.URL != "", sourceOff(mirror.Vulnrichment.Off()), stateMap["vulnrichment"]))
		}
		if mirror.ExploitDB != nil {
			u := mirror.ExploitDB.URL
			if u == "" {
				u = defaultExploitDBURL
			}
			items = append(items, buildFeedItem("exploitdb", "Exploit Database", "Public Exploits",
				"Public exploit code repository tracking verified proof-of-concept exploits.",
				u, mirror.ExploitDB.URL != "", sourceOff(mirror.ExploitDB.Off()), stateMap["exploitdb"]))
		}
		if mirror.Metasploit != nil {
			u := mirror.Metasploit.URL
			if u == "" {
				u = defaultMetasploitURL
			}
			items = append(items, buildFeedItem("metasploit", "Metasploit Framework", "Weaponized Modules",
				"Rapid7 Metasploit Framework database of weaponized exploitation modules.",
				u, mirror.Metasploit.URL != "", sourceOff(mirror.Metasploit.Off()), stateMap["metasploit"]))
		}
		if mirror.EUVD != nil {
			u := mirror.EUVD.URL
			if u == "" {
				u = defaultEUVDURL
			}
			items = append(items, buildFeedItem("euvd", "EUVD (ENISA)", "European Intelligence",
				"European Union Vulnerability Database tracking vulnerabilities and European exploitation.",
				u, mirror.EUVD.URL != "", sourceOff(mirror.EUVD.Off()), stateMap["euvd"]))
		}
		if mirror.VulnCheckKEV != nil {
			u := mirror.VulnCheckKEV.URL
			if u == "" {
				u = defaultVulnCheckURL
			}
			items = append(items, buildFeedItem("vulncheck_kev", "VulnCheck KEV", "Threat Intelligence",
				"VulnCheck Known Exploited Vulnerabilities catalog with commercial/community intelligence.",
				u, mirror.VulnCheckKEV.URL != "", sourceOff(mirror.VulnCheckKEV.Off()), stateMap["vulncheck_kev"]))
		}

		if mirror.SPDXLicenses != nil {
			u := mirror.SPDXLicenses.URL
			if u == "" {
				u = enrich.DefaultSPDXLicensesURL
			}
			items = append(items, buildFeedItem("spdx_licenses", "SPDX licence list", "Licences",
				"The SPDX licence ids, and which of them the OSI approved and the FSF calls free.",
				u, mirror.SPDXLicenses.URL != "", sourceOff(mirror.SPDXLicenses.Off()), stateMap["spdx_licenses"]))
		}

		// 3. Custom feeds
		for _, c := range mirror.Custom {
			feedType := "Custom Pull"
			targetURL := c.URL
			if c.PushTokenFile != "" {
				feedType = "Custom Push"
				targetURL = "/api/v1/feeds/" + c.Name
			}
			items = append(items, buildFeedItem(c.Name, strings.ToUpper(c.Name), feedType,
				"Custom in-house or licensed threat intelligence feed ("+c.Format+" format).",
				targetURL, true, sourceOff(c.Off()), stateMap[c.Name]))
		}
	}

	if sch, ok := a.feedSync.(FeedScheduled); ok {
		every, _ := sch.Schedule()
		for i := range items {
			if it := &items[i]; it.Status == "success" && it.LastSync != nil {
				at := it.LastSync.Add(every)
				it.NextSync = &at
			}
		}
	}
	return mirror, items, nil
}

// SetFeedProbeClient replaces the client of the connection test (tests that serve a feed from 127.0.0.1).
func (a *API) SetFeedProbeClient(c *http.Client) { a.probeClient = c }

func (a *API) feedProbeClient() *http.Client {
	if a.probeClient != nil {
		return a.probeClient
	}
	return enrich.NewFeedHTTPClient(6*time.Second, false)
}

func probeFeedURL(ctx context.Context, client *http.Client, name, targetURL string) FeedTestResult {
	start := time.Now()
	res := FeedTestResult{
		Name: name,
		URL:  redactFeedURL(targetURL),
	}

	if targetURL == "" || strings.HasPrefix(targetURL, "/") {
		res.Reachable = true
		res.StatusCode = 200
		res.LatencyMs = 0
		res.Message = "Local API endpoint / Push feed ready"
		return res
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		res.Error = "the address is not a valid URL"
		res.Message = "Failed to construct request"
		return res
	}
	req.Header.Set("User-Agent", "Rampart-FeedProbe/1.0")

	resp, err := client.Do(req)
	// Some endpoints reject HEAD (like 405 Method Not Allowed, 403 Forbidden, 400 Bad Request), retry with small range GET
	if err == nil && (resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest) {
		_ = resp.Body.Close()
		getReq, gerr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if gerr == nil {
			getReq.Header.Set("User-Agent", "Rampart-FeedProbe/1.0")
			getReq.Header.Set("Range", "bytes=0-1024")
			if gresp, err2 := client.Do(getReq); err2 == nil {
				resp = gresp
				err = nil
			}
		}
	}

	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		safeErr := domain.SanitizeFeedError(err)
		res.Error = safeErr
		res.Message = "Connection failed: " + safeErr
		return res
	}
	defer func() { _ = resp.Body.Close() }()

	res.StatusCode = resp.StatusCode
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		res.Reachable = true
		res.Message = fmt.Sprintf("Upstream reachable (HTTP %d OK)", resp.StatusCode)
	} else if resp.StatusCode == 403 {
		res.Message = "Upstream reachable, but access was denied (HTTP 403)"
	} else if resp.StatusCode == 429 {
		res.Message = "Upstream reachable, but rate-limited (HTTP 429)"
	} else {
		res.Message = fmt.Sprintf("Upstream responded with HTTP %d", resp.StatusCode)
	}
	return res
}

func redactFeedURL(raw string) string { return domain.RedactFeedURL(raw) }

func buildFeedItem(name, displayName, category, description, targetURL string, isMirror bool, disabledReason string, st domain.FeedState) FeedItemResponse {
	enabled := disabledReason == ""
	status := "idle"
	if !enabled {
		status = "disabled"
	} else if st.Status != "" {
		status = st.Status
	}

	lic, attr := feedAttribution(name)
	it := FeedItemResponse{
		Name:           name,
		DisplayName:    displayName,
		Category:       category,
		Description:    description,
		URL:            redactFeedURL(targetURL),
		rawURL:         targetURL,
		IsMirror:       isMirror,
		Enabled:        enabled,
		DisabledReason: disabledReason,
		Status:         status,
		Records:        st.Records,
		LastSync:       st.LastSync,
		LastAttempt:    st.FinishedAt,
		DurationMs:     st.DurationMs,
		License:        lic,
		Attribution:    attr,
	}
	// What is kept about an earlier sync is not the state of this one.
	switch status {
	case "error":
		if st.Error != nil {
			clean := domain.SanitizeFeedErrorString(*st.Error)
			it.Error = &clean
		}
	case "queued":
		it.QueuePosition = st.QueuePosition
	case "syncing":
		it.StartedAt = st.StartedAt
		it.Progress = st.Progress
	}
	return it
}

func feedAttribution(name string) (license, attribution string) {
	switch name {
	case "nvd":
		return "Public Domain (NIST)", "NIST National Vulnerability Database (NVD)"
	case "kev":
		return "Public Domain (CISA)", "CISA Known Exploited Vulnerabilities Catalog"
	case "epss":
		return "Public / FIRST EPSS", "FIRST Exploit Prediction Scoring System (EPSS)"
	case "osv":
		return "CC-BY-4.0", "Open Source Vulnerabilities (OSV)"
	case "mitre-cwe":
		return "MITRE CWE Terms of Use", "MITRE Common Weakness Enumeration (CWE)"
	case "mitre-capec":
		return "MITRE CAPEC Terms of Use", "MITRE Common Attack Pattern Enumeration and Classification (CAPEC)"
	case "spdx_licenses":
		return "Not stated by the publisher", "SPDX License List (Linux Foundation)"
	default:
		return "", ""
	}
}

// sourceOff is the reason of an optional or custom source: only its own switch can turn it off.
func sourceOff(off bool) string {
	if off {
		return enrich.FeedOffSwitched
	}
	return ""
}

func mirrorKEV(m *domain.FeedMirrorSpec) *domain.FeedMirrorSource {
	if m == nil {
		return nil
	}
	return m.KEV
}

func mirrorEPSS(m *domain.FeedMirrorSpec) *domain.FeedMirrorSource {
	if m == nil {
		return nil
	}
	return m.EPSS
}

// feedOffMessage says, in a sentence, why a feed that was asked for is not run.
func feedOffMessage(name, reason string) string {
	switch reason {
	case enrich.FeedOffSwitched:
		return "Feed " + name + " is switched off in the ClusterFeed (enabled: false)"
	case enrich.FeedOffEgress:
		return "Feed " + name + " is not read: egress is denied and the ClusterFeed gives it no mirror address"
	case enrich.FeedOffNoEcosystem:
		return "Feed " + name + " has no ecosystem chosen: name one in the ClusterFeed (osv.ecosystems) or in feeds.osvEcosystems"
	case enrich.FeedOffServerConfig:
		return "Feed " + name + " is switched off in the server's configuration (feeds.nvdDisabled)"
	}
	return "Feed " + name + " is switched off"
}
