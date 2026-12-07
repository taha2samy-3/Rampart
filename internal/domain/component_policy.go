package domain

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/cel-go/cel"
)

// ComponentPolicyKind is the policy kind for ComponentPolicy and ClusterComponentPolicy (docs/54 W5, D163).
const ComponentPolicyKind = "component_policy"

// ComponentPolicySpec defines a CEL-based policy evaluated against SBOM components (docs/54 W5, D157 Q7).
type ComponentPolicySpec struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Description string `json:"description,omitempty"`
	Mode        string `json:"mode,omitempty"`     // "enforce" | "audit" (default)
	Severity    string `json:"severity,omitempty"` // "info" | "low" | "medium" | "high" | "critical"
	Condition   string `json:"condition"`
}

// ComponentEvalInput is the CEL `component` variable exposed to ComponentPolicy expressions.
type ComponentEvalInput struct {
	Name         string
	Version      string
	Purl         string
	License      string
	LicenseGroup string
	Internal     bool
	Outdated     string
	AgeDays      int64
}

func componentPolicyCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("component", cel.MapType(cel.StringType, cel.DynType)),
	)
}

// ParseComponentPolicySpec validates and compiles a ComponentPolicy CEL expression.
func ParseComponentPolicySpec(raw []byte) (ComponentPolicySpec, error) {
	var s ComponentPolicySpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("spec is not a valid component policy spec: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "", "audit":
		s.Mode = "audit"
	case "enforce":
		s.Mode = "enforce"
	default:
		return s, fmt.Errorf("mode %q is not valid (use enforce or audit)", s.Mode)
	}
	switch strings.ToLower(strings.TrimSpace(s.Severity)) {
	case "":
		s.Severity = "medium"
	case "info", "low", "medium", "high", "critical":
		s.Severity = strings.ToLower(strings.TrimSpace(s.Severity))
	default:
		return s, fmt.Errorf("severity %q is not valid (use info, low, medium, high, or critical)", s.Severity)
	}
	if strings.TrimSpace(s.Condition) == "" {
		return s, fmt.Errorf("condition is required")
	}
	env, err := componentPolicyCELEnv()
	if err != nil {
		return s, err
	}
	ast, iss := env.Compile(s.Condition)
	if iss != nil && iss.Err() != nil {
		return s, fmt.Errorf("condition CEL compile error: %w", iss.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return s, fmt.Errorf("condition must evaluate to bool, got %s", ast.OutputType())
	}
	return s, nil
}

// EffectiveSeverity returns "info" when mode is audit (D157 Q7), or the configured severity when enforce.
func (s ComponentPolicySpec) EffectiveSeverity() Severity {
	if s.Mode == "audit" {
		return SeverityInfo
	}
	return Severity(s.Severity)
}

// EvaluateComponentPolicy evaluates a compiled ComponentPolicy condition against a component.
func EvaluateComponentPolicy(spec ComponentPolicySpec, c ComponentEvalInput) (bool, error) {
	env, err := componentPolicyCELEnv()
	if err != nil {
		return false, err
	}
	ast, iss := env.Compile(spec.Condition)
	if iss != nil && iss.Err() != nil {
		return false, iss.Err()
	}
	prg, err := env.Program(ast)
	if err != nil {
		return false, err
	}
	out, _, err := prg.Eval(map[string]any{
		"component": map[string]any{
			"name":         c.Name,
			"version":      c.Version,
			"purl":         c.Purl,
			"license":      c.License,
			"licenseGroup": c.LicenseGroup,
			"internal":     c.Internal,
			"outdated":     c.Outdated,
			"ageDays":      c.AgeDays,
		},
	})
	if err != nil {
		return false, err
	}
	b, _ := out.Value().(bool)
	return b, nil
}
