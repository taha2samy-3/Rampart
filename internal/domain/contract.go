package domain

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

// This file is the contract between the server and a parser: what a parser is given and what it emits. The parsers' repository has
// the same file, and enums.go, id.go, location.go and normalize/normalize.go with it. The server's CI compares them
// (hack/parser-contract.sh), so a field that is added here is added there (D223).

// RawFinding is emitted in streaming fashion by parsers (D11, D15, docs/05 §2).
type RawFinding struct {
	RuleID          string          `json:"rule_id"`
	RuleName        string          `json:"rule_name,omitempty"`
	RuleDescription string          `json:"rule_description,omitempty"`
	ScannerFamily   string          `json:"scanner_family"`
	ScannerName     string          `json:"scanner_name,omitempty"`
	ScannerVersion  string          `json:"scanner_version,omitempty"`
	Category        FindingCategory `json:"category"`
	ToolRecordID    string          `json:"tool_record_id,omitempty"`
	ToolSeverity    string          `json:"tool_severity"`
	Severity        Severity        `json:"severity"`
	Title           string          `json:"title"`
	Description     string          `json:"description,omitempty"`
	Location        Location        `json:"location"`
	CWEs            []int           `json:"cwes,omitempty"`
	VulnIDs         []string        `json:"vuln_ids,omitempty"` // CVE, GHSA, OSV
	CVSSVector      string          `json:"cvss_vector,omitempty"`
	SecretValue     string          `json:"secret_value,omitempty"` // For generating secret_hash
	// SecretVerified: the scanner tried the credential against its provider and it is live (docs/06 SECRET_VERIFIED).
	SecretVerified bool            `json:"secret_verified,omitempty"`
	VEX            *VEXStatement   `json:"vex,omitempty"`
	Attributes     map[string]any  `json:"attributes,omitempty"`
	RawPayload     json.RawMessage `json:"raw_payload,omitempty"`
}

// VEXStatement captures vulnerability exploitability exchange statements (OpenVEX / CSAF / CycloneDX VEX).
type VEXStatement struct {
	StatementID   uuid.UUID    `json:"statement_id"`
	VulnID        string       `json:"vuln_id"`
	State         FindingState `json:"state"` // affected | not_affected | under_investigation | fixed
	Justification string       `json:"justification,omitempty"`
	Impact        string       `json:"impact,omitempty"`
	Remediation   string       `json:"remediation,omitempty"`
	Action        string       `json:"action,omitempty"`
}

// ParseContext supplies the runtime parameters and boundaries to parsers (D11).
type ParseContext struct {
	TenantID      uuid.UUID     `json:"tenant_id"`
	ScanSourceID  uuid.UUID     `json:"scan_source_id"`
	ScannerFamily string        `json:"scanner_family"`
	Track         string        `json:"track"`
	UploadContext UploadContext `json:"upload_context"`
	// RecordError, when set, receives each record a parser could not read, so the rest of the report is still
	// processed (docs/16 D13: a run with record errors ends completed_with_errors). A parser that finds it nil
	// stops at the first bad record, as before.
	RecordError func(RecordError) `json:"-"`
	// Scanner, when set, receives the family of each tool whose results the report holds, also when the tool found nothing: a
	// report without findings then still says whose findings are gone (docs/16 D226). A parser calls it only for results it read
	// to the end, and not for a tool that says its scan failed. version is what the report says about that tool, and empty when it
	// does not say: many write it after the results, and a report without findings has no other place for it (D286).
	Scanner func(family, version string) `json:"-"`
}

// RecordError is one record of a report that could not be read: where it is in the report, and why, without the
// record's content (a report can hold secrets).
type RecordError struct {
	Where   string `json:"where"`
	Message string `json:"message"`
}

func (e *RecordError) Error() string {
	if e.Where == "" {
		return e.Message
	}
	return e.Where + ": " + e.Message
}

// UploadContext represents the canonical context payload supplied at upload time (D10).
type UploadContext struct {
	Application string `json:"application,omitempty"`
	Repository  string `json:"repository,omitempty"`
	Branch      string `json:"branch,omitempty"`
	// RefType says whether Branch names a branch or a tag ("branch", "tag"; empty is a branch) when Branch is a short
	// name. A full ref (refs/tags/v1.2) says it itself (ParseRef, D173).
	RefType     string `json:"ref_type,omitempty"`
	Commit      string `json:"commit,omitempty"`
	ImageRef    string `json:"image_ref,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	// Hostname names the machine the report is about; it excludes the repository, ref and image fields (D207).
	Hostname     string    `json:"hostname,omitempty"`
	Environment  string    `json:"environment,omitempty"`
	Service      string    `json:"service,omitempty"`
	Version      string    `json:"version,omitempty"`
	BuildID      string    `json:"build_id,omitempty"`
	PipelineURL  string    `json:"pipeline_url,omitempty"`
	ScanStarted  time.Time `json:"scan_started,omitzero"`
	ScanFinished time.Time `json:"scan_finished,omitzero"`
	Tags         []string  `json:"tags,omitempty"`
	// VEXDecider is who may decide findings through the VEX statements inside this upload: "user:<subject>" when the uploader
	// holds the triager role or higher, empty otherwise (an ingest or CI token). The gateway always sets it from the
	// authenticated caller and never takes it from the client (docs/51 step 1.2; /api/v1/vex requires the same role).
	VEXDecider string `json:"vex_decider,omitempty"`
	// ClusterReport says that the server read the report in a Kubernetes cluster, and about which object (D236). A client cannot say it.
	ClusterReport *ClusterReportRef `json:"cluster_report,omitempty"`
}

// ClusterReportRef is what a report of a cluster is about, and the resource it was read from.
type ClusterReportRef struct {
	Workload Workload `json:"workload"`
	Resource string   `json:"resource"`
}

// Workload names what a report found in a cluster is about: an object that a new version of the workload does not replace.
type Workload struct {
	Cluster    string `json:"cluster"`
	Namespace  string `json:"namespace,omitempty"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
}

// APIGroup returns the Kubernetes API group extracted from APIVersion, excluding the version.
// Core resources ("" or "v1") return "core"; synthetic cluster workloads (empty APIVersion and Namespace)
// return "core" as well.
func (w Workload) APIGroup() string {
	group, _, found := strings.Cut(w.APIVersion, "/")
	if !found {
		return "core"
	}
	if group == "" {
		return "core"
	}
	return group
}

// GroupKey is the group-aware canonical workload identity:
// cluster/namespace/apiGroup/Kind/name (or cluster/apiGroup/Kind/name when Namespace is empty).
// Callers migrating off Key() must reconcile existing assets and collector state before switching.
func (w Workload) GroupKey() string {
	grp := w.APIGroup()
	if w.Namespace == "" {
		return w.Cluster + "/" + grp + "/" + w.Kind + "/" + w.Name
	}
	return w.Cluster + "/" + w.Namespace + "/" + grp + "/" + w.Kind + "/" + w.Name
}

// Key is cluster/namespace/Kind/name, or cluster/Kind/name for an object of the cluster.
func (w Workload) Key() string {
	if w.Namespace == "" {
		return w.Cluster + "/" + w.Kind + "/" + w.Name
	}
	return w.Cluster + "/" + w.Namespace + "/" + w.Kind + "/" + w.Name
}
