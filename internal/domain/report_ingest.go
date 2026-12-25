package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// ReportIngestKind is the policy/resource kind for ReportIngest (docs/01 A3, D2).
const ReportIngestKind = "report_ingest"

// ReportIngestSpec asks Rampart to ingest one report that is already in its raw object storage (docs/04, A3, D177),
// for GitOps and for pipelines that write to storage themselves. It becomes an ordinary ingest run, as a presigned
// upload does.
type ReportIngestSpec struct {
	ApplicationSlug string `json:"applicationSlug"`
	// Parser names the parser (format hint) that reads the report: trivy, sarif, cyclonedx, a parser package...
	Parser string `json:"parser"`
	// ObjectKey is the object in the raw bucket. It lies under tenants/<tenant id>/ (D20).
	ObjectKey string `json:"objectKey"`
	// Bucket, when set, is the raw bucket's name; another bucket is refused, since Rampart reads only its own.
	Bucket string `json:"bucket,omitempty"`
	// SHA256, when set, is checked against the object before anything is parsed.
	SHA256     string `json:"sha256,omitempty"`
	Repository string `json:"repository,omitempty"`
	Branch     string `json:"branch,omitempty"`
	RefType    string `json:"refType,omitempty"`
	CommitSHA  string `json:"commitSha,omitempty"`
	ImageRef   string `json:"imageRef,omitempty"`
	// Hostname names the machine the report is about, instead of a repository or an image (D207).
	Hostname string `json:"hostname,omitempty"`
	// Track is refused: the track comes from the branch and the application, as for every upload (D10, D173).
	Track string `json:"track,omitempty"`
	// Ephemeral: the run adds and updates findings but closes none (the upload option noClose).
	Ephemeral bool `json:"ephemeral,omitempty"`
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
	sp.SHA256 = strings.ToLower(strings.TrimSpace(sp.SHA256))
	if sp.ApplicationSlug == "" {
		return sp, fmt.Errorf("report_ingest: applicationSlug is required")
	}
	if sp.Parser == "" {
		return sp, fmt.Errorf("report_ingest: parser is required")
	}
	if sp.ObjectKey == "" {
		return sp, fmt.Errorf("report_ingest: objectKey is required")
	}
	if strings.Contains(sp.ObjectKey, "..") || strings.HasPrefix(sp.ObjectKey, "/") || strings.Contains(sp.ObjectKey, "//") {
		return sp, fmt.Errorf("report_ingest: objectKey %q must be a relative storage key without path traversal", sp.ObjectKey)
	}
	if sp.SHA256 != "" && (len(sp.SHA256) != 64 || strings.Trim(sp.SHA256, "0123456789abcdef") != "") {
		return sp, fmt.Errorf("report_ingest: sha256 is the 64-character hexadecimal SHA-256 of the object")
	}
	if strings.TrimSpace(sp.Track) != "" {
		return sp, fmt.Errorf("report_ingest: track is not set by hand; it comes from branch and the application (D10, D173)")
	}
	if !ValidRefType(sp.RefType) {
		return sp, fmt.Errorf("report_ingest: refType %q is not branch or tag", sp.RefType)
	}
	uctx := sp.UploadContext()
	if err := uctx.CheckHostname(); err != nil {
		return sp, fmt.Errorf("report_ingest: %w", err)
	}
	sp.Hostname = uctx.Hostname
	return sp, nil
}

// ReportIngestObjectPrefix is the part of the raw bucket a tenant's ReportIngest may read (D20).
func ReportIngestObjectPrefix(tenantID uuid.UUID) string {
	return "tenants/" + tenantID.String() + "/"
}

// CheckReportIngestObject refuses an object outside the tenant's prefix or in another bucket (D20): a ReportIngest
// in one tenant's namespace must never make Rampart read another tenant's report.
func CheckReportIngestObject(sp ReportIngestSpec, tenantID uuid.UUID, rawBucket string) error {
	// S3 reads a key as a literal name, but an object store built on a file system may resolve "..", "." or "//":
	// tenants/<A>/../<B>/r.json starts with A's prefix and could name B's object. Only a key that is already in its
	// clean form is accepted, so the prefix check below means the same thing to every store.
	if k := sp.ObjectKey; k == "" || path.Clean("/"+k) != "/"+k || strings.ContainsAny(k, "\\\x00") || strings.ContainsFunc(k, unicode.IsControl) {
		return fmt.Errorf("objectKey %q must be a plain path: no \"..\", \".\", \"//\", backslash or control characters", sp.ObjectKey)
	}
	if !strings.HasPrefix(sp.ObjectKey, ReportIngestObjectPrefix(tenantID)) {
		return fmt.Errorf("objectKey must lie under %s (the tenant's own prefix, D20)", ReportIngestObjectPrefix(tenantID))
	}
	if sp.Bucket != "" && sp.Bucket != rawBucket {
		return fmt.Errorf("bucket %q is not Rampart's raw bucket; Rampart reads only its own", sp.Bucket)
	}
	return nil
}

// ReportIngestUploadKey is the idempotency key of the upload a ReportIngest becomes: one per resource and spec, so
// re-applying the same resource starts nothing, and a changed spec starts one new run. It hashes the parsed spec, not
// the bytes as stored, so the operator (which reads the resource) and the server (which reads the stored row) agree.
func ReportIngestUploadKey(namespace, name string, sp ReportIngestSpec) string {
	b, _ := json.Marshal(sp)
	sum := sha256.Sum256(b)
	return "reportingest:" + namespace + "/" + name + ":" + hex.EncodeToString(sum[:8])
}

// UploadContext is the context the run records, as an upload's would be.
func (sp ReportIngestSpec) UploadContext() UploadContext {
	return UploadContext{Application: sp.ApplicationSlug, Repository: strings.TrimSpace(sp.Repository), Branch: strings.TrimSpace(sp.Branch),
		RefType: sp.RefType, Commit: strings.TrimSpace(sp.CommitSHA), ImageRef: strings.TrimSpace(sp.ImageRef), Hostname: sp.Hostname}
}

// ReportIngestState is what the server last did with a ReportIngest (D177): the run it started for the spec named by
// UploadKey, or Reason and Message saying why none was started yet. The operator writes the resource's status from it.
type ReportIngestState struct {
	Namespace   string
	Name        string
	UploadKey   string
	IngestRunID *uuid.UUID
	Reason      string
	Message     string
	UpdatedAt   time.Time
}

// ReportIngestStateStore keeps ReportIngestState rows.
type ReportIngestStateStore interface {
	SaveReportIngestState(ctx context.Context, tenantID uuid.UUID, st ReportIngestState) error
	GetReportIngestState(ctx context.Context, tenantID uuid.UUID, namespace, name string) (*ReportIngestState, error)
	DeleteReportIngestState(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
}

// The reasons a ReportIngest is refused for good: nothing is tried again until its spec changes.
const (
	ReportIngestObjectOutsideTenant = "ObjectOutsideTenant"
	ReportIngestTooLarge            = "ReportTooLarge"
	ReportIngestSHA256Mismatch      = "SHA256Mismatch"
	ReportIngestUnknownParser       = "UnknownParser"
)

// ReportIngestRefusedForGood says whether a reason stays until the spec changes. The others are tried again: the object
// or the application may appear, and a parser's module may be installed.
func ReportIngestRefusedForGood(reason string) bool {
	switch reason {
	case ReportIngestObjectOutsideTenant, ReportIngestTooLarge, ReportIngestSHA256Mismatch, ReportIngestUnknownParser:
		return true
	}
	return false
}

// ReportIngestProgress is the state of a ReportIngest with the status of its run; the status is empty when the run was
// removed by retention.
type ReportIngestProgress struct {
	ReportIngestState
	RunStatus IngestRunStatus
}
