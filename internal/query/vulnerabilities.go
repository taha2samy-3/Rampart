package query

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/query/grammar"
	"rampart/internal/telemetry"

	"github.com/google/uuid"
)

// VulnerabilitySource reads the record the feeds hold of a vulnerability. PostgreSQL implements it on the
// feed syncer; the in-memory store has no feeds.
type VulnerabilitySource interface {
	Record(ctx context.Context, id string) (*enrich.VulnerabilityRecord, error)
}

// VulnerabilityRefresher fetches a vulnerability's record live from the upstream advisory sources: the "Refresh"
// button, and nothing else (a page view reads the database only). enrich.LiveAdvisory implements it with single
// flight per id and a cooldown; it returns *enrich.RefreshCooldownError or enrich.ErrLiveFetchOff when it will not fetch.
type VulnerabilityRefresher interface {
	Refresh(ctx context.Context, id string) (*enrich.VulnerabilityRecord, error)
}

// vulnIDPattern is what an identifier may hold (CVE-2021-44228, GHSA-xxxx-xxxx-xxxx, PYSEC-2020-1, OSV ids).
// It is checked before the id goes into a filter, so the path cannot carry a query of its own.
var vulnIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// VulnerabilityLister lists the vulnerabilities of a tenant's open findings.
type VulnerabilityLister interface {
	ListVulnerabilities(ctx context.Context, tenantID uuid.UUID, search string, kevOnly bool, after *domain.VulnerabilityPosition, limit int) ([]domain.VulnerabilitySummary, int, error)
}

// VulnerabilityMatrixReader returns CVSS × EPSS points and package roll-ups for active CVE findings.
type VulnerabilityMatrixReader interface {
	VulnerabilityMatrix(ctx context.Context, tenantID uuid.UUID, q domain.VulnerabilityMatrixFilter) (*domain.VulnerabilityMatrix, error)
}

// maxMatrixPackages is how many packages one request may name: a vulnerability is rarely in more.
const maxMatrixPackages = 50

// handleVulnerabilityMatrix handles GET /api/v1/vulnerabilities/matrix.
func (a *API) handleVulnerabilityMatrix(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	st, ok := a.store.(VulnerabilityMatrixReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The vulnerability matrix needs PostgreSQL")
		return
	}
	q := r.URL.Query()
	var appID *uuid.UUID
	if s := strings.TrimSpace(q.Get("application_id")); s != "" {
		parsed, err := uuid.Parse(s)
		if err != nil {
			problem(w, http.StatusBadRequest, "validation", "application_id must be a UUID")
			return
		}
		appID = &parsed
	}
	search := strings.TrimSpace(q.Get("q"))
	if len(search) > 200 || strings.ContainsRune(search, 0) || !utf8.ValidString(search) {
		problem(w, http.StatusBadRequest, "validation", "q is at most 200 characters of text")
		return
	}
	kev := q.Get("kev")
	if kev != "" && kev != "true" && kev != "false" {
		problem(w, http.StatusBadRequest, "validation", "kev is true or false")
		return
	}
	limit := 500
	if s := q.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 || limit > 2000 {
			problem(w, http.StatusBadRequest, "validation", "limit is a number from 1 to 2000")
			return
		}
	}
	packages := q["package"]
	if len(packages) > maxMatrixPackages || slices.ContainsFunc(packages, func(p string) bool {
		return p == "" || len(p) > 500 || strings.ContainsRune(p, 0) || !utf8.ValidString(p)
	}) {
		problem(w, http.StatusBadRequest, "validation", fmt.Sprintf("package is the key of a package, given at most %d times", maxMatrixPackages))
		return
	}
	res, err := st.VulnerabilityMatrix(r.Context(), tenantID, domain.VulnerabilityMatrixFilter{ApplicationID: appID, Search: search, KEVOnly: kev == "true", Packages: packages, Limit: limit})
	if err != nil {
		slog.ErrorContext(r.Context(), "building vulnerability matrix failed", "err", err)
		problem(w, http.StatusInternalServerError, "internal", "Failed to build the vulnerability matrix")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// VulnerabilityList is GET /api/v1/vulnerabilities.
type VulnerabilityList struct {
	Items      []domain.VulnerabilitySummary `json:"items"`
	Total      int                           `json:"total"` // of every page
	NextCursor string                        `json:"next_cursor,omitempty"`
}

// handleListVulnerabilities lists the vulnerabilities of the open findings, counted over all of them.
func (a *API) handleListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	st, ok := a.store.(VulnerabilityLister)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The list of vulnerabilities needs PostgreSQL")
		return
	}
	q := r.URL.Query()
	search := strings.TrimSpace(q.Get("q"))
	if len(search) > 200 || strings.ContainsRune(search, 0) || !utf8.ValidString(search) {
		problem(w, http.StatusBadRequest, "validation", "q is at most 200 characters of text")
		return
	}
	kev := q.Get("kev")
	if kev != "" && kev != "true" && kev != "false" {
		problem(w, http.StatusBadRequest, "validation", "kev is true or false")
		return
	}
	limit := 50
	if s := q.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 || limit > 200 {
			problem(w, http.StatusBadRequest, "validation", "limit is a number from 1 to 200")
			return
		}
	}
	var after *domain.VulnerabilityPosition
	if c := q.Get("cursor"); c != "" {
		if after = decodeVulnerabilityCursor(c); after == nil {
			problem(w, http.StatusBadRequest, "validation", "The cursor is not valid")
			return
		}
	}
	items, total, err := st.ListVulnerabilities(r.Context(), tenantID, search, kev == "true", after, limit+1)
	if err != nil {
		slog.ErrorContext(r.Context(), "listing vulnerabilities failed", "err", err)
		problem(w, http.StatusInternalServerError, "internal", "Failed to list the vulnerabilities")
		return
	}
	out := VulnerabilityList{Items: items, Total: total}
	if len(items) > limit {
		out.Items = items[:limit]
		last := out.Items[limit-1]
		out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(last.RiskScore) + " " + last.ID))
	}
	writeJSON(w, http.StatusOK, out)
}

func decodeVulnerabilityCursor(s string) *domain.VulnerabilityPosition {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	score, id, ok := strings.Cut(string(raw), " ")
	n, err := strconv.ParseInt(score, 10, 32)
	if !ok || err != nil || id == "" || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
		return nil
	}
	return &domain.VulnerabilityPosition{RiskScore: int(n), ID: id}
}

// VulnerabilityResponse is GET /api/v1/vulnerabilities/{id} (docs/11).
type VulnerabilityResponse struct {
	ID     string                      `json:"id"`
	Known  bool                        `json:"known"` // a feed has the record; false still gives the public links
	Record *enrich.VulnerabilityRecord `json:"record,omitempty"`
	Links  []string                    `json:"links"`
}

// handleGetVulnerability returns what the feeds know of an id, whatever parser reported it: the description,
// CVSS, EPSS, KEV, CWE, references and aliases. A finding whose report carried only the id is described by this.
func (a *API) handleGetVulnerability(w http.ResponseWriter, r *http.Request) {
	if _, err := a.resolveTenant(r); err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !vulnIDPattern.MatchString(id) {
		problem(w, http.StatusBadRequest, "validation", "Not a vulnerability identifier")
		return
	}
	out := VulnerabilityResponse{ID: strings.ToUpper(id), Links: enrich.VulnerabilityLinks(strings.ToUpper(id), false)}
	if src, ok := a.intel.(VulnerabilitySource); ok {
		rec, err := src.Record(r.Context(), id)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Failed to read the vulnerability record")
			return
		}
		if rec != nil {
			out.Known, out.Record, out.ID, out.Links = true, rec, rec.ID, rec.Links
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleRefreshVulnerability fetches a vulnerability live from the upstream advisory sources (OSV, then NVD) and
// stores it (docs/44, docs/51 step 1.5). It needs the triager role: the fetch spends the server's upstream quota,
// which a viewer must not be able to drain. One fetch per id runs at a time and the same id is not fetched again
// within the cooldown (AGENTS.md section 4): a later click gets 429 with Retry-After. The upstream error is logged
// with the request id and not echoed: it can carry upstream URLs and answers that are not the caller's to read.
func (a *API) handleRefreshVulnerability(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.requireRole(w, r, domain.PermAnalyze); !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !vulnIDPattern.MatchString(id) {
		problem(w, http.StatusBadRequest, "validation", "Not a vulnerability identifier")
		return
	}
	ref, ok := a.intel.(VulnerabilityRefresher)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "This server cannot fetch advisories live: it needs PostgreSQL")
		return
	}
	out := VulnerabilityResponse{ID: strings.ToUpper(id), Links: enrich.VulnerabilityLinks(strings.ToUpper(id), false)}
	rec, err := ref.Refresh(r.Context(), id)
	var cool *enrich.RefreshCooldownError
	switch {
	case errors.As(err, &cool):
		secs := int(math.Ceil(cool.RetryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		problem(w, http.StatusTooManyRequests, "refresh-cooldown", fmt.Sprintf("This vulnerability was refreshed less than %d minutes ago. Try again in %d seconds.", int(enrich.DefaultRefreshCooldown/time.Minute), secs))
		return
	case errors.Is(err, enrich.ErrLiveFetchOff):
		problem(w, http.StatusConflict, "live-fetch-off", "This server does not fetch advisories live (ClusterFeed egress is deny): the record is what the feeds hold")
		return
	case err != nil:
		reqID := telemetry.RequestID(r.Context())
		slog.Warn("vulnerability refresh: the upstream advisory sources failed", "id", id, "request_id", reqID, "error", err)
		problem(w, http.StatusBadGateway, "upstream_sync_failed", "The upstream advisory sources (OSV, NVD) could not be read; the reason is in the server log under request id "+reqID)
		return
	}
	if rec != nil {
		out.Known, out.Record, out.ID, out.Links = true, rec, rec.ID, rec.Links
	}
	writeJSON(w, http.StatusOK, out)
}

// ImpactApplication is one application a vulnerability is found in.
type ImpactApplication struct {
	ID          uuid.UUID       `json:"id"`
	Slug        string          `json:"slug"`
	Name        string          `json:"name"`
	Findings    int             `json:"findings"`
	Open        int             `json:"open"`
	MaxSeverity domain.Severity `json:"max_severity"`
	MaxScore    int             `json:"max_risk_score"`
	AssetIDs    []uuid.UUID     `json:"asset_ids"`
}

// VulnerabilityImpact is GET /api/v1/vulnerabilities/{id}/impact (docs/11): where this tenant has the vulnerability.
type VulnerabilityImpact struct {
	ID           string              `json:"id"`
	Findings     int                 `json:"findings"`
	Open         int                 `json:"open"`
	Applications []ImpactApplication `json:"applications"`
	// Packages are the packages of the open findings, each installed version once: what to upgrade, and to which version.
	Packages  []ImpactPackage `json:"packages"`
	Truncated bool            `json:"truncated,omitempty"`
}

const impactLimit = 5000

// handleVulnerabilityImpact lists the applications and assets of this tenant that have the vulnerability, by the
// id or any alias of it (a GHSA finding counts for its CVE), most affected first.
func (a *API) handleVulnerabilityImpact(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !vulnIDPattern.MatchString(id) {
		problem(w, http.StatusBadRequest, "validation", "Not a vulnerability identifier")
		return
	}
	querier, ok := a.store.(FindingQuerier)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Store does not support finding queries")
		return
	}
	q, err := grammar.Parse("cve:" + id)
	if err != nil {
		problem(w, http.StatusBadRequest, "validation", "Not a vulnerability identifier")
		return
	}
	found, err := querier.QueryFindings(r.Context(), tenantID, &q, "-score", impactLimit+1, nil)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the findings")
		return
	}
	out := VulnerabilityImpact{ID: strings.ToUpper(id), Applications: []ImpactApplication{}}
	if len(found) > impactLimit {
		found, out.Truncated = found[:impactLimit], true
	}
	out.Packages = a.impactPackages(r.Context(), tenantID, out.ID, found)
	byApp := map[uuid.UUID]*ImpactApplication{}
	assets := map[uuid.UUID]map[uuid.UUID]bool{}
	for _, f := range found {
		out.Findings++
		active := f.State.IsActive()
		if active {
			out.Open++
		}
		appID := f.ApplicationID
		ia := byApp[appID]
		if ia == nil {
			ia = &ImpactApplication{ID: appID, AssetIDs: []uuid.UUID{}}
			if app, err := a.store.GetApplication(r.Context(), tenantID, appID); err == nil && app != nil {
				ia.Slug, ia.Name = app.Slug, app.Name
			}
			byApp[appID], assets[appID] = ia, map[uuid.UUID]bool{}
		}
		ia.Findings++
		if active {
			ia.Open++
			if f.Severity.Rank() > ia.MaxSeverity.Rank() {
				ia.MaxSeverity = f.Severity
			}
			ia.MaxScore = max(ia.MaxScore, f.RiskScore)
		}
		if !assets[appID][f.AssetID] {
			assets[appID][f.AssetID] = true
			ia.AssetIDs = append(ia.AssetIDs, f.AssetID)
		}
	}
	for _, ia := range byApp {
		out.Applications = append(out.Applications, *ia)
	}
	sort.Slice(out.Applications, func(i, j int) bool {
		x, y := out.Applications[i], out.Applications[j]
		if x.Open != y.Open {
			return x.Open > y.Open
		}
		return x.Name < y.Name
	})
	writeJSON(w, http.StatusOK, out)
}
