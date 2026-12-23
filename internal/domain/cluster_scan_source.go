package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ClusterScanSourceKind is the stored kind of a ClusterScanSource (D236).
const ClusterScanSourceKind = "cluster_scan_source"

// ClusterScanSourceSpec says which reports that tools keep in the cluster are read, and whose they are. It names resources and parsers;
// Rampart itself knows no tool.
type ClusterScanSourceSpec struct {
	// Cluster is the name of this cluster in the names of the workloads.
	Cluster string `json:"cluster"`
	// Interval is how often the reports are looked at. Default 5m.
	Interval string               `json:"interval,omitempty"`
	Reports  []ClusterReportGroup `json:"reports,omitempty"`
	// RunningImages reads the pods too, and keeps which workload runs which image (D238).
	RunningImages bool                  `json:"runningImages,omitempty"`
	Tenants       []ClusterReportTenant `json:"tenants,omitempty"`
	// ClusterReportsTenant is the tenant that gets the reports about the cluster itself. Empty: they are not read.
	ClusterReportsTenant string           `json:"clusterReportsTenant,omitempty"`
	IngestionPolicy      *IngestionPolicy `json:"ingestionPolicy,omitempty"`
	Suspend              bool             `json:"suspend,omitempty"`
}

// ClusterReportGroup is resources of one API group and version that one parser reads.
type ClusterReportGroup struct {
	Group     string   `json:"group"`
	Version   string   `json:"version"`
	Resources []string `json:"resources"`
	Parser    string   `json:"parser"`
}

// ClusterReportTenant gives a tenant the reports of namespaces it does not own (Tenant.spec.namespaces). A namespace a tenant owns is
// that tenant's, whatever is said here (D20).
type ClusterReportTenant struct {
	Tenant            string            `json:"tenant"`
	NamespaceSelector NamespaceSelector `json:"namespaceSelector"`
}

// NamespaceSelector picks namespaces by labels, all of which have to match.
type NamespaceSelector struct {
	MatchLabels map[string]string `json:"matchLabels"`
}

// Matches says whether labels has all the labels of the selector. An empty selector matches nothing.
func (s NamespaceSelector) Matches(labels map[string]string) bool {
	for k, v := range s.MatchLabels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return len(s.MatchLabels) > 0
}

// Bounds of a ClusterScanSource.
const (
	MinClusterScanInterval     = time.Minute
	MaxClusterScanInterval     = 24 * time.Hour
	DefaultClusterScanInterval = 5 * time.Minute
	MaxClusterReportGroups     = 20
	MaxClusterReportResources  = 30
	MaxClusterReportTenants    = 200
)

var (
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	apiVersion   = regexp.MustCompile(`^v[1-9][0-9]*((alpha|beta)[1-9][0-9]*)?$`)
	apiResource  = regexp.MustCompile(`^[a-z]([a-z0-9]{0,62})$`)
)

// ParseClusterScanSourceSpec reads and checks a spec. What it does not know is refused: a setting that does nothing would be a promise
// the source breaks.
func ParseClusterScanSourceSpec(raw []byte) (ClusterScanSourceSpec, error) {
	var sp ClusterScanSourceSpec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sp); err != nil {
		return sp, fmt.Errorf("cluster scan source: %w", err)
	}
	if !dnsLabel.MatchString(sp.Cluster) {
		return sp, fmt.Errorf("cluster: %q is not a name of lower-case letters, digits and hyphens, up to 63 characters", sp.Cluster)
	}
	if sp.Interval != "" {
		d, err := time.ParseDuration(sp.Interval)
		if err != nil || d < MinClusterScanInterval || d > MaxClusterScanInterval {
			return sp, fmt.Errorf("interval: %q is not a time from %s to %s, such as 5m", sp.Interval, MinClusterScanInterval, MaxClusterScanInterval)
		}
	}
	if len(sp.Reports) == 0 && !sp.RunningImages {
		return sp, errors.New("reports, or runningImages: true, is expected: this source would read nothing")
	}
	if len(sp.Reports) > MaxClusterReportGroups {
		return sp, fmt.Errorf("reports: at most %d entries, not %d", MaxClusterReportGroups, len(sp.Reports))
	}
	seen := map[string]bool{}
	for i, r := range sp.Reports {
		at := fmt.Sprintf("reports[%d]", i)
		// The groups of Kubernetes itself hold Secrets and the like. A report is always a custom resource.
		if !dnsSubdomain.MatchString(r.Group) || !strings.Contains(r.Group, ".") || strings.HasSuffix(r.Group, ".k8s.io") {
			return sp, fmt.Errorf("%s.group: %q is not the API group of a report", at, r.Group)
		}
		if r.Group == "rampart.aspm.dev" {
			return sp, fmt.Errorf("%s.group: Rampart's own resources are not reports", at)
		}
		if !apiVersion.MatchString(r.Version) {
			return sp, fmt.Errorf("%s.version: %q is not a version such as v1 or v1alpha1", at, r.Version)
		}
		if strings.TrimSpace(r.Parser) == "" || strings.TrimSpace(r.Parser) != r.Parser || len(r.Parser) > 253 {
			return sp, fmt.Errorf("%s.parser: the name of a parser is expected", at)
		}
		if len(r.Resources) == 0 || len(r.Resources) > MaxClusterReportResources {
			return sp, fmt.Errorf("%s.resources: from 1 to %d names are expected", at, MaxClusterReportResources)
		}
		for _, res := range r.Resources {
			if !apiResource.MatchString(res) {
				return sp, fmt.Errorf("%s.resources: %q is not the plural name of a resource in lower case, such as vulnerabilityreports", at, res)
			}
			if name := res + "." + r.Group; seen[name] {
				return sp, fmt.Errorf("%s.resources: %s is listed twice", at, name)
			} else {
				seen[name] = true
			}
		}
	}
	if len(sp.Tenants) > MaxClusterReportTenants {
		return sp, fmt.Errorf("tenants: at most %d entries", MaxClusterReportTenants)
	}
	for i, t := range sp.Tenants {
		if !dnsLabel.MatchString(t.Tenant) {
			return sp, fmt.Errorf("tenants[%d].tenant: %q is not the name of a tenant", i, t.Tenant)
		}
		if len(t.NamespaceSelector.MatchLabels) == 0 {
			return sp, fmt.Errorf("tenants[%d].namespaceSelector: at least one label is expected: an empty one would mean every namespace", i)
		}
	}
	if sp.ClusterReportsTenant != "" && !dnsLabel.MatchString(sp.ClusterReportsTenant) {
		return sp, fmt.Errorf("clusterReportsTenant: %q is not the name of a tenant", sp.ClusterReportsTenant)
	}
	if err := sp.IngestionPolicy.Validate(); err != nil {
		return sp, fmt.Errorf("ingestionPolicy: %w", err)
	}
	if p := sp.IngestionPolicy; p != nil && len(p.TrackedRefs) > 0 {
		return sp, errors.New("ingestionPolicy.trackedRefs: a report of a cluster has no branch")
	}
	return sp, nil
}

// Every is how often the source is looked at.
func (sp ClusterScanSourceSpec) Every() time.Duration {
	if d, err := time.ParseDuration(sp.Interval); err == nil && d > 0 {
		return d
	}
	return DefaultClusterScanInterval
}

// ClusterReportState is what was last read of the reports of one resource about one workload.
type ClusterReportState struct {
	TenantID uuid.UUID
	Source   string // the ClusterScanSource
	Resource string // vulnerabilityreports.aquasecurity.github.io
	Workload Workload
	// Digest is of the versions of the reports, and Reports how many there were.
	Digest  string
	Reports int
	// FewerSince is when there were first fewer reports than Reports. Nil: there are not.
	FewerSince *time.Time
	ContentSHA string
	AssetID    uuid.UUID
	RunID      *uuid.UUID
	UpdatedAt  time.Time
}

// ClusterReportCount is how much of a source and resource is about the workloads of one tenant.
type ClusterReportCount struct {
	Source, Cluster, Resource string
	Workloads, Reports        int
	ReadAt                    time.Time // the last change
}

// ClusterResourceStatus is what the last look at one resource gave.
type ClusterResourceStatus struct {
	Resource  string `json:"resource"`
	Parser    string `json:"parser"`
	Reports   int    `json:"reports"`
	Workloads int    `json:"workloads"`
	// NoTenant counts reports of namespaces that belong to no tenant. They are not read.
	NoTenant int    `json:"noTenant,omitempty"`
	Started  int    `json:"started,omitempty"` // runs, in the last look
	Waiting  int    `json:"waiting,omitempty"` // workloads left for the next look
	Reason   string `json:"reason,omitempty"`  // why it is not read; empty when it is
	Message  string `json:"message,omitempty"`
}

// ClusterScanSourceStatus is what the server says of a ClusterScanSource.
type ClusterScanSourceStatus struct {
	Name    string `json:"name"`
	Cluster string `json:"cluster"`
	// Identity tells this cluster from every other: the server closes nothing because of what another cluster does not have.
	Identity  string                  `json:"identity,omitempty"`
	SpecHash  string                  `json:"specHash"`
	CheckedAt time.Time               `json:"checkedAt"`
	Reason    string                  `json:"reason,omitempty"`
	Message   string                  `json:"message,omitempty"`
	Resources []ClusterResourceStatus `json:"resources"`
	// Running is what the look at the pods gave. Nil: the source does not read them.
	Running *ClusterRunningStatus `json:"running,omitempty"`
}

// ClusterRunningStatus is what the last look at the pods gave.
type ClusterRunningStatus struct {
	Pods      int `json:"pods"`
	Workloads int `json:"workloads"`
	Images    int `json:"images"`
	// NoTenant counts pods of namespaces that belong to no tenant. They are not kept.
	NoTenant int    `json:"noTenant,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Message  string `json:"message,omitempty"`
}

// ClusterScanSourceStatusStore keeps the status of each source.
type ClusterScanSourceStatusStore interface {
	SaveClusterScanSourceStatus(ctx context.Context, st ClusterScanSourceStatus) error
	ListClusterScanSourceStatus(ctx context.Context) ([]ClusterScanSourceStatus, error)
	DeleteClusterScanSourceStatus(ctx context.Context, name string) error
}
