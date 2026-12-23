package exception_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/risk"
)

func spec(over map[string]any) []byte {
	m := map[string]any{"condition": "finding.severity == 'low'", "justification": "behind the VPN", "owner": "sara@acme.example", "expiresAt": "2027-03-01T00:00:00Z"}
	for k, v := range over {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return b
}

func parse(t *testing.T, over map[string]any) *exception.Exception {
	t.Helper()
	e, err := exception.Parse(spec(over))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestParse_Defaults(t *testing.T) {
	s := parse(t, map[string]any{"owner": " Sara@Acme.example ", "justification": " why "}).Spec
	if s.OnExpiry != "reactivate" || s.MaxFindings != exception.DefaultMaxFindings || s.Owner != "sara@acme.example" || s.Justification != "why" {
		t.Errorf("%+v", s)
	}
	parse(t, map[string]any{"maxFindings": exception.MaxFindingsLimit, "onExpiry": "notify_only"})
	parse(t, map[string]any{"expiresAt": "2020-01-01T00:00:00Z"}) // one that is over stays a valid resource
}

func TestParse_Refusals(t *testing.T) {
	for name, c := range map[string]struct {
		over map[string]any
		says string
	}{
		"no condition":            {map[string]any{"condition": nil}, "condition"},
		"misspelt field":          {map[string]any{"condition": "finding.severty == 'low'"}, "severty"},
		"misspelt app field":      {map[string]any{"condition": "app.critcality == 'low'"}, "critcality"},
		"not a condition":         {map[string]any{"condition": "finding.severity"}, "true or false"},
		"no justification":        {map[string]any{"justification": "  "}, "justification"},
		"a justification too big": {map[string]any{"justification": strings.Repeat("x", domain.MaxNote+1)}, "at most"},
		"an impact too big":       {map[string]any{"impactStatement": strings.Repeat("x", domain.MaxNote+1)}, "at most"},
		"no owner":                {map[string]any{"owner": nil}, "owner"},
		"an owner without e-mail": {map[string]any{"owner": "sara"}, "e-mail"},
		"no end":                  {map[string]any{"expiresAt": nil}, "has to end"},
		"an end that is no date":  {map[string]any{"expiresAt": "next year"}, "next year"},
		"what expiry does":        {map[string]any{"onExpiry": "delete"}, "onExpiry"},
		"too many":                {map[string]any{"maxFindings": exception.MaxFindingsLimit + 1}, "maxFindings"},
		"fewer than none":         {map[string]any{"maxFindings": -1}, "maxFindings"},
		"unknown field":           {map[string]any{"approver": "x@y"}, "approver"},
	} {
		if _, err := exception.Parse(spec(c.over)); !errors.Is(err, exception.ErrException) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The decision holds for what the exception says, however it is written.
func TestHash(t *testing.T) {
	base := parse(t, nil).Hash()
	for name, over := range map[string]map[string]any{
		"defaults written out": {"maxFindings": 100, "onExpiry": "reactivate", "restartSlaOnExpiry": false},
		"another time zone":    {"expiresAt": "2027-03-01T02:00:00+02:00"},
		"case of the owner":    {"owner": "SARA@acme.example"},
	} {
		if parse(t, over).Hash() != base {
			t.Errorf("%s is taken for a change", name)
		}
	}
	for field, v := range map[string]any{"condition": "finding.severity == 'info'", "justification": "other", "impactStatement": "x", "owner": "omar@acme.example",
		"expiresAt": "2027-03-02T00:00:00Z", "onExpiry": "notify_only", "restartSlaOnExpiry": true, "maxFindings": 101} {
		if parse(t, map[string]any{field: v}).Hash() == base {
			t.Errorf("a changed %s is not noticed", field)
		}
	}
}

// A condition that reads the state still covers the finding once the exception took it.
func TestCovers_JudgesAnAcceptedFindingAsItWas(t *testing.T) {
	e := parse(t, map[string]any{"condition": "finding.state == 'affected'"})
	for name, c := range map[string]struct {
		state, previous domain.FindingState
		want            bool
	}{
		"affected":                        {domain.StateAffected, "", true},
		"open":                            {domain.StateOpen, "", false},
		"accepted, was affected":          {domain.StateRiskAccepted, domain.StateAffected, true},
		"accepted, was open":              {domain.StateRiskAccepted, domain.StateOpen, false},
		"accepted, what it was is lost":   {domain.StateRiskAccepted, "", false},
		"decided otherwise, was affected": {domain.StateNotAffected, domain.StateAffected, false},
	} {
		f := &domain.Finding{State: c.state, PreviousState: c.previous}
		if got, err := e.Covers(f, risk.AppInputOf(nil), time.Now()); err != nil || got != c.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
		if f.State != c.state {
			t.Errorf("%s: the finding was changed", name)
		}
	}
}

func TestPick(t *testing.T) {
	in := func(ref, condition string, limit, taken int) *exception.InForce {
		return &exception.InForce{Ref: ref, Exception: parse(t, map[string]any{"condition": condition, "maxFindings": limit}), Acceptance: &domain.RiskAcceptance{FindingIDs: make([]uuid.UUID, taken)}}
	}
	other, full, room, later := in("other", "finding.severity == 'high'", 5, 0), in("full", "true", 2, 2), in("room", "true", 2, 1), in("later", "true", 2, 0)
	broken := in("broken", "finding.cwes[0] == 1", 5, 0) // cannot be decided for a finding without one
	f := &domain.Finding{State: domain.StateOpen, Severity: domain.SeverityLow}
	x, over := exception.Pick([]*exception.InForce{other, broken, full, room, later}, f, risk.AppInputOf(nil), time.Now())
	if x != room || len(over) != 1 || over[0] != full {
		t.Errorf("picked %+v, over %+v", x, over)
	}
	if x, over := exception.Pick([]*exception.InForce{full, other}, f, risk.AppInputOf(nil), time.Now()); x != nil || len(over) != 1 {
		t.Errorf("picked %+v, over %+v", x, over)
	}
	for _, st := range []domain.FindingState{domain.StateNotAffected, domain.StateFixed, domain.StateRiskAccepted} {
		if x, over := exception.Pick([]*exception.InForce{room, full}, &domain.Finding{State: st}, risk.AppInputOf(nil), time.Now()); x != nil || over != nil {
			t.Errorf("a finding that is %s was picked", st)
		}
	}
}
