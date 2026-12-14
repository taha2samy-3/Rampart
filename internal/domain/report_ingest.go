package domain

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ReportIngestKind is the policy/resource kind for ReportIngest (docs/01 A3, D2).
const ReportIngestKind = "report_ingest"

// ReportIngestSpec describes a GitOps / operator-driven ingestion of a report object already in object storage (A3).
type ReportIngestSpec struct {
	ApplicationSlug string `json:"applicationSlug"`
	Parser          string `json:"parser"`
	ObjectKey       string `json:"objectKey"`
	Bucket          string `json:"bucket,omitempty"`
	Branch          string `json:"branch,omitempty"`
	CommitSHA       string `json:"commitSha,omitempty"`
	Track           string `json:"track,omitempty"`
	Ephemeral       bool   `json:"ephemeral,omitempty"`
}

// ParseReportIngestSpec unmarshals and validates a ReportIngest spec.
func ParseReportIngestSpec(raw []byte) (ReportIngestSpec, error) {
	var sp ReportIngestSpec
	if err := json.Unmarshal(raw, &sp); err != nil {
		return sp, fmt.Errorf("report_ingest: invalid JSON spec: %w", err)
	}
	sp.ApplicationSlug = strings.TrimSpace(sp.ApplicationSlug)
	sp.Parser = strings.TrimSpace(sp.Parser)
	sp.ObjectKey = strings.TrimSpace(sp.ObjectKey)
	if sp.ApplicationSlug == "" {
		return sp, fmt.Errorf("report_ingest: applicationSlug is required")
	}
	if sp.Parser == "" {
		return sp, fmt.Errorf("report_ingest: parser is required")
	}
	if sp.ObjectKey == "" {
		return sp, fmt.Errorf("report_ingest: objectKey is required")
	}
	if strings.Contains(sp.ObjectKey, "..") || strings.HasPrefix(sp.ObjectKey, "/") {
		return sp, fmt.Errorf("report_ingest: objectKey %q must be a relative storage key without path traversal", sp.ObjectKey)
	}
	return sp, nil
}
