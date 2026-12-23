package query

import (
	"net/http"
	"time"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// Who sets a limit that is in force.
const (
	limitOfPlatform = "platform"
	limitOfTenant   = "tenant"
)

// PlatformLimits are the limits of the configuration, which the quotas of a tenant can only lower (D79, D233).
type PlatformLimits struct {
	UploadsPerHour    int64
	ReportBytes       int64
	RequestsPerSecond int
}

// SetPlatformLimits tells the API the limits it shows at GET /api/v1/limits.
func (a *API) SetPlatformLimits(l PlatformLimits) {
	if l.RequestsPerSecond <= 0 {
		l.RequestsPerSecond = domain.DefaultRequestsPerSecond
	}
	a.limits = l
}

// UploadLimit is how many reports may still be uploaded in this hour.
type UploadLimit struct {
	Limit int64 `json:"limit"`
	// Used counts this clock hour, over every source and token. It stops at the limit: refused uploads are not shown.
	Used int64 `json:"used"`
	// SetBy is platform or tenant: whose limit it is.
	SetBy string `json:"set_by"`
	// ResetsAt is when the next hour begins.
	ResetsAt time.Time `json:"resets_at"`
}

// SizeLimit is the largest report that is accepted.
type SizeLimit struct {
	Limit int64  `json:"limit"`
	SetBy string `json:"set_by"`
}

// TenantLimits is the answer of GET /api/v1/limits.
type TenantLimits struct {
	UploadsPerHour UploadLimit `json:"uploads_per_hour"`
	ReportBytes    SizeLimit   `json:"report_bytes"`
	// RequestsPerSecond is for each caller, on each replica.
	RequestsPerSecond int `json:"requests_per_second"`
}

// handleGetLimits handles GET /api/v1/limits: what the tenant may send, and how much of it is used (D233).
func (a *API) handleGetLimits(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	q, err := a.store.TenantQuotas(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read the limits of the tenant")
		return
	}
	hour := time.Now().UTC().Truncate(domain.UploadsQuotaWindow)
	used, err := a.store.GetQuotaUsage(r.Context(), tenantID, domain.UploadsQuotaKey, hour)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read how much of the limits is used")
		return
	}
	by := func(own bool) string {
		if own {
			return limitOfTenant
		}
		return limitOfPlatform
	}
	perHour, ownHour := q.UploadsPerHour(a.limits.UploadsPerHour)
	size, ownSize := q.ReportBytes(a.limits.ReportBytes)
	writeJSON(w, http.StatusOK, TenantLimits{
		UploadsPerHour:    UploadLimit{Limit: perHour, Used: min(used, perHour), SetBy: by(ownHour), ResetsAt: hour.Add(domain.UploadsQuotaWindow)},
		ReportBytes:       SizeLimit{Limit: size, SetBy: by(ownSize)},
		RequestsPerSecond: a.limits.RequestsPerSecond,
	})
}
