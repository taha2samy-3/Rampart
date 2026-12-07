package domain

import "testing"

func TestComponentPolicy_ParseAndEval(t *testing.T) {
	s, err := ParseComponentPolicySpec([]byte(`{
		"mode": "enforce",
		"severity": "high",
		"condition": "component.licenseGroup == 'strong-copyleft' && !component.internal"
	}`))
	if err != nil {
		t.Fatalf("ParseComponentPolicySpec: %v", err)
	}
	if s.EffectiveSeverity() != SeverityHigh {
		t.Fatalf("expected high, got %s", s.EffectiveSeverity())
	}

	hit, err := EvaluateComponentPolicy(s, ComponentEvalInput{
		Name: "gpl-lib", License: "GPL-3.0-only", LicenseGroup: "strong-copyleft", Internal: false,
	})
	if err != nil || !hit {
		t.Fatalf("expected policy hit, got hit=%v err=%v", hit, err)
	}

	// Internal component is exempted by !component.internal (W7 + W5)
	miss, err := EvaluateComponentPolicy(s, ComponentEvalInput{
		Name: "acme-lib", License: "GPL-3.0-only", LicenseGroup: "strong-copyleft", Internal: true,
	})
	if err != nil || miss {
		t.Fatalf("expected internal component exempted, got hit=%v err=%v", miss, err)
	}

	// Audit mode writes info only (D157 Q7)
	auditSpec, err := ParseComponentPolicySpec([]byte(`{"mode":"audit","severity":"critical","condition":"component.outdated == 'major'"}`))
	if err != nil || auditSpec.EffectiveSeverity() != SeverityInfo {
		t.Fatalf("audit mode severity: %v %v", auditSpec.EffectiveSeverity(), err)
	}
}
