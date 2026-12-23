package domain

import (
	"fmt"
	"time"
)

// TenantQuotas are the limits of Tenant.spec.quotas (docs/04, D233). Nil is no limit of its own: the platform's applies. A
// quota only lowers the platform's limit, the rule of D79 and D224: whoever writes a Tenant cannot lift it above what the
// platform was sized for.
type TenantQuotas struct {
	// MaxIngestsPerHour lowers limits.ingestPerHour: how many reports the tenant may hand over in one clock hour.
	MaxIngestsPerHour *int64 `json:"maxIngestsPerHour,omitempty"`
	// MaxReportBytes lowers ingest.maxReportBytes: the size of one report.
	MaxReportBytes *int64 `json:"maxReportBytes,omitempty"`
}

const (
	// UploadsQuotaKey is the counter of a tenant's uploads in quota_usage (D73).
	UploadsQuotaKey = "ingest:uploads"
	// UploadsQuotaWindow is the window that counter counts in.
	UploadsQuotaWindow = time.Hour
	// DefaultUploadsPerHour applies when limits.ingestPerHour is not set.
	DefaultUploadsPerHour int64 = 1000
	// DefaultRequestsPerSecond applies when limits.apiPerSecond is not set.
	DefaultRequestsPerSecond = 50
)

// Validate refuses a quota that is not positive: "nothing at all" is said by disabling the sources, not by a zero that reads
// like "no limit".
func (q TenantQuotas) Validate() error {
	if q.MaxIngestsPerHour != nil && *q.MaxIngestsPerHour <= 0 {
		return fmt.Errorf("quotas.maxIngestsPerHour must be positive, got %d", *q.MaxIngestsPerHour)
	}
	if q.MaxReportBytes != nil && *q.MaxReportBytes <= 0 {
		return fmt.Errorf("quotas.maxReportBytes must be positive, got %d", *q.MaxReportBytes)
	}
	return nil
}

// UploadsPerHour is the limit that applies, and whether it is the tenant's own.
func (q TenantQuotas) UploadsPerHour(platform int64) (int64, bool) {
	if platform <= 0 {
		platform = DefaultUploadsPerHour
	}
	return lower(q.MaxIngestsPerHour, platform)
}

// ReportBytes is the largest report that is accepted, and whether that is the tenant's own limit.
func (q TenantQuotas) ReportBytes(platform int64) (int64, bool) {
	return lower(q.MaxReportBytes, platform)
}

func lower(own *int64, platform int64) (int64, bool) {
	if own != nil && *own > 0 && *own < platform {
		return *own, true
	}
	return platform, false
}
