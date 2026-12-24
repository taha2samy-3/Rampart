package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// RetentionPolicyKind is how a RetentionPolicy or ClusterRetentionPolicy is stored (D244).
const RetentionPolicyKind = "retention"

// Whose word a retention period is: the lists of the API and the audit log say it.
const (
	RetentionByConfig  = "configuration"
	RetentionByCluster = "cluster"
	RetentionByTenant  = "tenant"
)

// RetentionSpec is the spec of a RetentionPolicy or ClusterRetentionPolicy: only what is written changes, the rest stays as the
// level above has it (tenant, then cluster, then configuration). A pointer tells "not written" from 0, which keeps for ever.
type RetentionSpec struct {
	OccurrencesDays      *int               `json:"occurrencesDays,omitempty"`
	RawReportsDays       *int               `json:"rawReportsDays,omitempty"`
	SecretReportsDays    *int               `json:"secretReportsDays,omitempty"`
	ResolvedFindingsDays *int               `json:"resolvedFindingsDays,omitempty"`
	RunResultsDays       *int               `json:"runResultsDays,omitempty"`
	SBOMs                *SBOMRetentionSpec `json:"sboms,omitempty"`
	// EventsDays and AuditDays: ClusterRetentionPolicy only. The timelines and the audit log of all tenants share monthly
	// partitions that are dropped whole, and nothing may delete single rows of them (D46, D53).
	EventsDays *int `json:"eventsDays,omitempty"`
	AuditDays  *int `json:"auditDays,omitempty"`
}

// SBOMRetentionSpec is SBOMRetention as it is written in a resource.
type SBOMRetentionSpec struct {
	KeepPerTrack *int `json:"keepPerTrack,omitempty"`
	MaxAgeDays   *int `json:"maxAgeDays,omitempty"`
}

// ParseRetentionSpec reads and checks a spec. A field it does not know is refused: a mistyped period would otherwise be ignored
// in silence, and data deleted that somebody meant to keep.
func ParseRetentionSpec(raw []byte, cluster bool) (*RetentionSpec, error) {
	var s RetentionSpec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("retention policy: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("retention policy: the spec must be one object")
	}
	if !cluster && (s.EventsDays != nil || s.AuditDays != nil) {
		return nil, errors.New("retention policy: eventsDays and auditDays are set for the whole platform, in a ClusterRetentionPolicy: these logs are kept in months that all tenants share")
	}
	if len(s.fields(nil)) == 0 {
		return nil, errors.New("retention policy: the spec sets nothing")
	}
	// The minimums do not depend on the other fields, so the spec is checked alone: every field it does not set is "for ever".
	if err := s.over(RetentionPolicy{}).Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// retentionField is one period: what is written, and where it goes.
type retentionField struct {
	name  string
	value int
	to    *int
}

// fields lists what the spec sets, each with its place in p (nil when only the names are wanted).
func (s *RetentionSpec) fields(p *RetentionPolicy) []retentionField {
	if p == nil {
		p = &RetentionPolicy{}
	}
	sb := s.SBOMs
	if sb == nil {
		sb = &SBOMRetentionSpec{}
	}
	var out []retentionField
	for _, f := range []struct {
		name string
		v    *int
		to   *int
	}{
		{"occurrencesDays", s.OccurrencesDays, &p.OccurrencesDays},
		{"rawReportsDays", s.RawReportsDays, &p.RawReportsDays},
		{"secretReportsDays", s.SecretReportsDays, &p.SecretReportsDays},
		{"resolvedFindingsDays", s.ResolvedFindingsDays, &p.ResolvedFindingsDays},
		{"runResultsDays", s.RunResultsDays, &p.RunResultsDays},
		{"sboms.keepPerTrack", sb.KeepPerTrack, &p.SBOMs.KeepPerTrack},
		{"sboms.maxAgeDays", sb.MaxAgeDays, &p.SBOMs.MaxAgeDays},
		{"eventsDays", s.EventsDays, &p.EventsDays},
		{"auditDays", s.AuditDays, &p.AuditDays},
	} {
		if f.v != nil {
			out = append(out, retentionField{f.name, *f.v, f.to})
		}
	}
	return out
}

// over returns base with what the spec sets.
func (s *RetentionSpec) over(base RetentionPolicy) RetentionPolicy {
	for _, f := range s.fields(&base) {
		*f.to = f.value
	}
	return base
}

// RetentionInForce is the retention of one tenant, and whose word each period is.
type RetentionInForce struct {
	Policy RetentionPolicy
	// Resources are the resources that are read: "cluster/<name>" and "<namespace>/<name>".
	Resources []string
	setBy     map[string]string
}

// SetBy says whose a period is, by the name it has in a resource ("sboms.maxAgeDays").
func (r RetentionInForce) SetBy(field string) string {
	if by, ok := r.setBy[field]; ok {
		return by
	}
	return RetentionByConfig
}

// ResolveRetention puts the resources over the configuration: the ClusterRetentionPolicy first, then the RetentionPolicy of the
// tenant. Of several at one level the one named default is in force, else the first by name, as for every policy (D41). An error
// means that nothing may be deleted: what somebody wanted to keep is not known.
func ResolveRetention(config RetentionPolicy, stored []StoredPolicyObject) (RetentionInForce, error) {
	out := RetentionInForce{Policy: config, setBy: map[string]string{}}
	for _, level := range []string{RetentionByCluster, RetentionByTenant} {
		p := inForceOf(stored, level)
		if p == nil {
			continue
		}
		spec, err := ParseRetentionSpec(p.Spec, level == RetentionByCluster)
		if err != nil {
			return RetentionInForce{}, fmt.Errorf("%s: %w", p.Ref(), err)
		}
		out.Policy = spec.over(out.Policy)
		for _, f := range spec.fields(nil) {
			out.setBy[f.name] = level
		}
		out.Resources = append(out.Resources, p.Ref())
	}
	return out, nil
}

// Ref names a stored policy: "cluster/<name>" or "<namespace>/<name>".
func (p StoredPolicyObject) Ref() string {
	if p.Origin == RetentionByCluster {
		return "cluster/" + p.Name
	}
	return p.Namespace + "/" + p.Name
}

// NamedPeriod is one period of a policy, by the name it has in a resource.
type NamedPeriod struct {
	Name  string
	Value int
}

// Periods lists every period of the policy, in the order a person reads them.
func (p RetentionPolicy) Periods() []NamedPeriod {
	return []NamedPeriod{
		{"resolvedFindingsDays", p.ResolvedFindingsDays}, {"occurrencesDays", p.OccurrencesDays},
		{"rawReportsDays", p.RawReportsDays}, {"secretReportsDays", p.SecretReportsDays}, {"runResultsDays", p.RunResultsDays},
		{"sboms.maxAgeDays", p.SBOMs.MaxAgeDays}, {"sboms.keepPerTrack", p.SBOMs.KeepPerTrack},
		{"eventsDays", p.EventsDays}, {"auditDays", p.AuditDays},
	}
}

// inForceOf returns the policy of a level that is in force, or nil.
func inForceOf(stored []StoredPolicyObject, origin string) *StoredPolicyObject {
	var of []StoredPolicyObject
	for _, p := range stored {
		if p.Origin == origin && p.InForce {
			of = append(of, p)
		}
	}
	if len(of) == 0 {
		return nil
	}
	first := slices.MinFunc(of, func(a, b StoredPolicyObject) int {
		if (a.Name == "default") != (b.Name == "default") {
			if a.Name == "default" {
				return -1
			}
			return 1
		}
		return slices.Compare([]string{a.Name, a.Namespace}, []string{b.Name, b.Namespace})
	})
	return &first
}
