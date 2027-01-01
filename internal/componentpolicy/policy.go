// Package componentpolicy holds the component policies (docs/54 W5, D163, D202): a CEL condition over one component of
// an SBOM and the application it belongs to. A component that matches is a finding.
package componentpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

// Kind is how ComponentPolicy and ClusterComponentPolicy are stored.
const Kind = "component_policy"

// Limits: a policy runs once for every component of every SBOM.
const (
	MaxConditionLen = 8192  // room for a list of banned packages
	CostLimit       = 10000 // per component
	maxTitleLen     = 200
)

// Spec is the spec of a ComponentPolicy or ClusterComponentPolicy: one condition, and what a match becomes.
type Spec struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Description string `json:"description,omitempty"`
	Mode        string `json:"mode,omitempty"`     // audit (the default) or enforce
	Category    string `json:"category,omitempty"` // license or supply_chain (the default)
	Severity    string `json:"severity,omitempty"` // of an enforced policy; medium by default
	Title       string `json:"title,omitempty"`    // of the findings, before the component's name and version
	Condition   string `json:"condition"`
}

// IsEnabled reports whether the policy is evaluated.
func (s Spec) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// EffectiveSeverity is info in audit mode (D157 Q7), and the configured severity when enforced.
func (s Spec) EffectiveSeverity() domain.Severity {
	if s.Mode == "audit" {
		return domain.SeverityInfo
	}
	return domain.Severity(s.Severity)
}

// Component is the `component` variable. It is a declared type, so a misspelt field is refused when the policy is
// applied. A fact the SBOM or the registries did not state is empty, never guessed.
type Component struct {
	Purl              string            `cel:"purl"`
	PurlBase          string            `cel:"purlBase"` // the purl without version and qualifiers
	Type              string            `cel:"type"`     // the CycloneDX type: library, application, container...
	Name              string            `cel:"name"`
	Version           string            `cel:"version"`
	License           string            `cel:"license"`           // as the SBOM states it
	Licenses          []string          `cel:"licenses"`          // the SPDX ids in it
	LicenseExpression string            `cel:"licenseExpression"` // one SPDX expression, when all of it is known
	LicenseGroups     []string          `cel:"licenseGroups"`     // the licence groups it is in
	Direct            bool              `cel:"direct"`
	Scope             string            `cel:"scope"` // required, optional, excluded
	Hashes            map[string]string `cel:"hashes"`
	Supplier          string            `cel:"supplier"`
	CPE               string            `cel:"cpe"`
	Internal          bool              `cel:"internal"`      // one of the tenant's internal packages
	LatestVersion     string            `cel:"latestVersion"` // empty when no registry said
	Outdated          string            `cel:"outdated"`      // current, major, minor, patch, behind, or empty when unknown
	AgeDays           int64             `cel:"ageDays"`       // whole days since this version was published, or UnknownAge
}

// UnknownAge is the age of a version that no registry gave a date for. It is below every age, so "older than" is not true of it.
const UnknownAge = -1

// ErrPolicy is a policy refused, with the reason in its message.
var ErrPolicy = errors.New("component policy refused")

// Policy is a compiled policy.
type Policy struct {
	Spec Spec
	prog cel.Program
}

var celEnv, celEnvErr = newEnv()

func newEnv() (*cel.Env, error) {
	return cel.NewEnv(append(risk.AppVariable(),
		ext.NativeTypes(reflect.TypeOf(Component{}), ext.ParseStructTags(true)),
		cel.Variable("component", cel.ObjectType("componentpolicy.Component")),
	)...)
}

// Parse reads a spec as JSON (the CRD's spec), fills the defaults and compiles the condition.
func Parse(raw []byte) (*Policy, error) {
	if celEnvErr != nil {
		return nil, celEnvErr
	}
	refuse := func(format string, a ...any) (*Policy, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrPolicy}, a...)...)
	}
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return refuse("%v", err)
	}
	pick := func(field, v, def string, allowed ...string) (string, error) {
		if v == "" {
			return def, nil
		}
		for _, a := range allowed {
			if v == a {
				return v, nil
			}
		}
		return "", fmt.Errorf("%w: %s %q is not one of %s", ErrPolicy, field, v, strings.Join(allowed, ", "))
	}
	var err error
	if s.Mode, err = pick("mode", s.Mode, "audit", "audit", "enforce"); err != nil {
		return nil, err
	}
	if s.Category, err = pick("category", s.Category, "supply_chain", "license", "supply_chain"); err != nil {
		return nil, err
	}
	if s.Severity, err = pick("severity", s.Severity, "medium", "info", "low", "medium", "high", "critical"); err != nil {
		return nil, err
	}
	if len(s.Title) > maxTitleLen {
		return refuse("title is longer than %d characters", maxTitleLen)
	}
	if strings.TrimSpace(s.Condition) == "" || len(s.Condition) > MaxConditionLen {
		return refuse("condition must be a CEL condition of at most %d characters", MaxConditionLen)
	}
	ast, iss := celEnv.Compile(s.Condition)
	if iss != nil && iss.Err() != nil {
		return refuse("condition: %v", iss.Err())
	}
	// A field of `app` has no declared type, so a bare one is only known to be a boolean once it is read.
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return refuse("condition must be true or false, not %s", ast.OutputType())
	}
	prog, err := celEnv.Program(ast, cel.CostLimit(CostLimit))
	if err != nil {
		return refuse("condition: %v", err)
	}
	p := &Policy{Spec: s, prog: prog}
	// Run once with every field set: a misspelt field of `app` fails here and not on an SBOM.
	// Dynamic keys under app.attributes or component.hashes are absent from the synthetic probe.
	if _, err := p.Match(probe, risk.FullAppInput()); err != nil && !risk.IsDynamicProbeMiss(s.Condition, err, "component.hashes") {
		return refuse("condition: %v", err)
	}
	return p, nil
}

var probe = Component{Purl: "pkg:npm/a@1.0.0", PurlBase: "pkg:npm/a", Type: "library", Name: "a", Version: "1.0.0", License: "MIT", Licenses: []string{"MIT"},
	LicenseExpression: "MIT", LicenseGroups: []string{"permissive"}, Direct: true, Scope: "required", Hashes: map[string]string{"SHA-256": "00"}, Supplier: "s",
	CPE: "cpe:2.3:a:a:a:1.0.0:*:*:*:*:*:*:*", Internal: true, LatestVersion: "2.0.0", Outdated: "major", AgeDays: 400}

// Match evaluates the condition for one component. An error is a condition that could not be decided, never a "no".
func (p *Policy) Match(c Component, app risk.AppInput) (bool, error) {
	out, _, err := p.prog.Eval(map[string]any{"component": c, "app": app.Activation()})
	if err != nil {
		return false, err
	}
	hit, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("the condition gave %s, not true or false", out.Type().TypeName())
	}
	return hit, nil
}
