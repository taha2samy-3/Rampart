package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/license"
)

// LicenseGroupKind is the kind under which ClusterLicenseGroup and LicenseGroup resources are stored in
// cluster_policy and policy_object (docs/54 W6, D158).
const LicenseGroupKind = "license_group"

// LicenseGroupSpec is the spec of a ClusterLicenseGroup or LicenseGroup: a named set of SPDX licences.
type LicenseGroupSpec struct {
	Description string   `json:"description,omitempty"`
	Licenses    []string `json:"licenses"`
	// Basis says where the grouping comes from (a standard, a convention, or the owner's own choice), so a reader can
	// tell data from advice.
	Basis string `json:"basis,omitempty"`
}

// licenseRefPattern is the SPDX form of a reference to a licence outside the list (SPDX 2.3 annex D, idstring).
var licenseRefPattern = regexp.MustCompile(`^(DocumentRef-[A-Za-z0-9.\-]+:)?LicenseRef-[A-Za-z0-9.\-]+$`)

// ParseLicenseGroupSpec validates a licence group. Every entry must be an id of the SPDX licence list Rampart
// carries (active or deprecated; the list's version is in the refusal) or a LicenseRef-; anything else is refused
// with its reason, since a group that silently drops a misspelt id would put nothing in that group. Ids are returned
// in the list's case, without duplicates.
func ParseLicenseGroupSpec(raw []byte) (LicenseGroupSpec, error) {
	var s LicenseGroupSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("spec is not a valid licence group: %w", err)
	}
	if len(s.Licenses) == 0 {
		return s, fmt.Errorf("licenses is empty: a licence group lists at least one SPDX licence id")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(s.Licenses))
	var unknown []string
	for _, l := range s.Licenses {
		l = strings.TrimSpace(l)
		if l == "" {
			unknown = append(unknown, `""`)
			continue
		}
		id, ok := license.IsKnownID(l)
		if !ok && licenseRefPattern.MatchString(l) {
			id, ok = l, true
		}
		if !ok {
			unknown = append(unknown, l)
			continue
		}
		if !seen[strings.ToLower(id)] {
			seen[strings.ToLower(id)] = true
			out = append(out, id)
		}
	}
	if len(unknown) > 0 {
		return s, fmt.Errorf("not SPDX licence ids (SPDX licence list %s, or LicenseRef-...): %s", license.ListVersion(), strings.Join(unknown, ", "))
	}
	s.Licenses = out
	return s, nil
}

// StoredLicenseGroup is a ClusterLicenseGroup or LicenseGroup as stored.
type StoredLicenseGroup struct {
	Origin    string // "cluster" or "tenant"
	Namespace string
	Name      string
	// Spec is the spec in force (the last valid one), or the latest spec when none was ever valid.
	Spec []byte
	// InForce says whether a valid spec is in force (and so whether the group places components).
	InForce   bool
	Error     string // why the latest spec is refused; empty when it is accepted
	UpdatedAt time.Time
}

// Key is how the API and the resolution name the group: its name, or namespace/name for a tenant's group, so a
// tenant's group and a cluster group of the same name stay apart (as analyzers do, D144).
func (g StoredLicenseGroup) Key() string {
	if g.Origin == "tenant" {
		return g.Namespace + "/" + g.Name
	}
	return g.Name
}

// LicenseGroupStore lists the licence groups a tenant sees: the cluster's and its own.
type LicenseGroupStore interface {
	ListLicenseGroups(ctx context.Context, tenantID uuid.UUID) ([]StoredLicenseGroup, error)
}

// LicenseGroupsInForce turns stored groups into the groups resolution reads: only those with a valid spec in force.
func LicenseGroupsInForce(stored []StoredLicenseGroup) []license.Group {
	var out []license.Group
	for _, g := range stored {
		if !g.InForce {
			continue
		}
		spec, err := ParseLicenseGroupSpec(g.Spec)
		if err != nil {
			continue
		}
		out = append(out, license.Group{Key: g.Key(), Licenses: spec.Licenses})
	}
	return out
}
