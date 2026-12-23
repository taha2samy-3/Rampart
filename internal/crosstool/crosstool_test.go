package crosstool

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

var on = CrossTool{Enabled: true}

type opt func(*Member)

func member(n byte, family string, opts ...opt) Member {
	m := Member{Finding: &domain.Finding{ID: uuid.UUID{15: n}, Category: domain.CategorySCA, RuleScannerFamily: family, State: domain.StateOpen, Severity: domain.SeverityHigh,
		Detection: domain.DetectionPresent, FirstSeen: time.Date(2026, 12, int(n), 0, 0, 0, 0, time.UTC)}}
	for _, o := range opts {
		o(&m)
	}
	return m
}

func state(s domain.FindingState) opt { return func(m *Member) { m.Finding.State = s } }
func severity(s domain.Severity) opt  { return func(m *Member) { m.Finding.Severity = s } }
func ticket(m *Member)                { m.Ticketed = true }
func owner(m *Member)                 { m.Finding.OwnerSource = "manual" }
func codeowner(m *Member)             { m.Finding.OwnerSource = "codeowners" }
func aside_(of byte) opt {
	return func(m *Member) {
		m.Finding.State, m.Finding.PreviousState, m.Finding.CrossTool, m.Finding.DuplicateOfID = domain.StateDuplicate, domain.StateOpen, domain.CrossToolAside, &uuid.UUID{15: of}
	}
}
func function(name string) opt {
	return func(m *Member) {
		m.Finding.Category, m.Finding.Location.Code = domain.CategorySAST, &domain.CodeLocation{FilePath: "a.go", LogicalLocation: name}
	}
}

// apply does what a plan says, as the store does.
func apply(changes []Change) {
	for _, c := range changes {
		f := c.Finding
		if c.Of == nil {
			f.State, f.PreviousState, f.CrossTool, f.DuplicateOfID = f.PreviousState, "", "", nil
			continue
		}
		if f.CrossTool == "" {
			f.PreviousState = f.State
		}
		f.State, f.CrossTool, f.DuplicateOfID = domain.StateDuplicate, domain.CrossToolAside, c.Of
	}
}

func TestPlan(t *testing.T) {
	code := CrossTool{Enabled: true, Categories: []domain.FindingCategory{domain.CategorySAST}}
	for _, tc := range []struct {
		name   string
		policy CrossTool
		group  []Member
		want   map[byte]byte // the finding, and what it becomes a duplicate of; 0: no duplicate any more
	}{
		{"the older stands for the newer", on, []Member{member(2, "grype"), member(1, "trivy")}, map[byte]byte{2: 1}},
		{"the more severe stands for the older", on, []Member{member(1, "trivy"), member(2, "grype", severity(domain.SeverityCritical))}, map[byte]byte{1: 2}},
		{"one alone", on, []Member{member(1, "trivy")}, nil},
		{"two of one tool are two", on, []Member{member(1, "trivy"), member(2, "trivy")}, nil},
		{"two of one tool, and another tool's", on, []Member{member(1, "trivy"), member(2, "trivy"), member(3, "grype")}, map[byte]byte{3: 1}},
		{"as it should be", on, []Member{member(1, "trivy"), member(2, "grype", aside_(1))}, nil},
		{"off by default", CrossTool{}, []Member{member(1, "trivy"), member(2, "grype")}, nil},
		{"switched off", CrossTool{}, []Member{member(1, "trivy"), member(2, "grype", aside_(1)), member(3, "snyk", aside_(1))}, map[byte]byte{2: 0, 3: 0}},
		{"another category", CrossTool{Enabled: true, Categories: []domain.FindingCategory{domain.CategorySAST}}, []Member{member(1, "trivy"), member(2, "grype", aside_(1))}, map[byte]byte{2: 0}},
		{"the first is fixed: the next stands", on, []Member{member(1, "trivy", state(domain.StateFixed)), member(2, "grype", aside_(1)), member(3, "snyk", aside_(1))}, map[byte]byte{2: 0, 3: 2}},
		{"all fixed", on, []Member{member(1, "trivy", state(domain.StateFixed)), member(2, "grype", state(domain.StateFixed))}, nil},
		{"a decision stands for what another tool finds later", on, []Member{member(1, "trivy", state(domain.StateNotAffected)), member(2, "grype")}, map[byte]byte{2: 1}},
		{"a decision stands before what is more recent and open", on, []Member{member(1, "trivy"), member(2, "grype", state(domain.StateRiskAccepted))}, map[byte]byte{1: 2}},
		{"a decision about less does not cover more", on, []Member{member(1, "trivy", state(domain.StateRiskAccepted)), member(2, "grype", severity(domain.SeverityCritical))}, nil},
		{"what is put aside and becomes more severe than the decision comes back", on, []Member{member(1, "trivy", state(domain.StateRiskAccepted)), member(2, "grype", aside_(1), severity(domain.SeverityCritical))}, map[byte]byte{2: 0}},
		{"a ticket: it stands, although it is newer", on, []Member{member(1, "trivy"), member(2, "grype", ticket)}, map[byte]byte{1: 2}},
		{"one ticket about both", on, []Member{member(1, "trivy", ticket), member(2, "grype", ticket)}, map[byte]byte{2: 1}},
		{"an owner that a person set", on, []Member{member(1, "trivy"), member(2, "grype", owner)}, map[byte]byte{1: 2}},
		{"an owner from the file is not somebody's work", on, []Member{member(1, "trivy"), member(2, "grype", codeowner)}, map[byte]byte{2: 1}},
		{"two that people work on", on, []Member{member(1, "trivy", ticket), member(2, "grype", state(domain.StateUnderInvestigation))}, nil},
		{"what a person took out stays out", on, []Member{member(1, "trivy"), member(2, "grype", func(m *Member) { m.Finding.CrossTool = domain.CrossToolApart })}, nil},
		{"a person's duplicate stays one", on, []Member{member(1, "trivy"), member(2, "grype", state(domain.StateDuplicate))}, nil},
		{"a person's duplicate stands for nothing", on, []Member{member(1, "trivy", state(domain.StateDuplicate)), member(2, "grype")}, nil},
		{"code: the same function", code, []Member{member(1, "semgrep", function("f")), member(2, "codeql", function("f"))}, map[byte]byte{2: 1}},
		{"code: only the file is known", code, []Member{member(1, "semgrep", function("")), member(2, "codeql", function(""))}, nil},
		{"code: one tool found two places", code, []Member{member(1, "semgrep", function("f")), member(2, "codeql", function("f")), member(3, "codeql", function("f"))}, nil},
		{"code is not covered unless it is named", on, []Member{member(1, "semgrep", function("f")), member(2, "codeql", function("f"))}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changes := Plan(tc.policy, tc.group)
			got := map[byte]byte{}
			for _, c := range changes {
				of := byte(0)
				if c.Of != nil {
					of = c.Of[15]
				}
				got[c.Finding.ID[15]] = of
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for id, of := range tc.want {
				if g, ok := got[id]; !ok || g != of {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
			apply(changes)
			if again := Plan(tc.policy, tc.group); len(again) != 0 {
				t.Errorf("a second plan changes %d more: the group would never rest", len(again))
			}
		})
	}
}

// Whatever a group looks like, a plan leaves something open while a tool reports something open, and rests after one step.
func TestPlan_NothingIsLost(t *testing.T) {
	states := []opt{state(domain.StateOpen), aside_(1), aside_(2), state(domain.StateFixed), state(domain.StateNotAffected), state(domain.StateUnderInvestigation), ticket}
	sev := []opt{severity(domain.SeverityLow), severity(domain.SeverityCritical)}
	families := []string{"trivy", "grype"}
	n := len(states) * len(sev) * len(families)
	pick := func(id byte, i int) Member {
		return member(id, families[i%2], sev[i/2%2], states[i/4])
	}
	for i := range n * n * n {
		group := []Member{pick(1, i%n), pick(2, i/n%n), pick(3, i/n/n)}
		worst := 0
		for _, m := range group {
			if m.Finding.State.IsActive() || m.Finding.PutAside() {
				worst = max(worst, m.Finding.Severity.Rank())
			}
		}
		apply(Plan(on, group))
		shown := 0
		for _, m := range group {
			if m.Finding.State.IsActive() || decided(m.Finding) {
				shown = max(shown, m.Finding.Severity.Rank())
			}
			if m.Finding.PutAside() {
				of := group[m.Finding.DuplicateOfID[15]-1].Finding
				if of.PutAside() || of.State == domain.StateFixed || of.State == domain.StateDuplicate {
					t.Fatalf("group %d: a duplicate of a finding that stands for nothing (%s)", i, of.State)
				}
			}
		}
		if shown < worst {
			t.Fatalf("group %d: the most severe open finding is hidden behind a lesser one", i)
		}
		if again := Plan(on, group); len(again) != 0 {
			t.Fatalf("group %d does not rest", i)
		}
		apply(Plan(CrossTool{}, group))
		for _, m := range group {
			if m.Finding.CrossTool != "" || m.Finding.State == domain.StateDuplicate {
				t.Fatalf("group %d: switched off, and still a duplicate", i)
			}
		}
	}
}

func TestParse(t *testing.T) {
	for raw, want := range map[string]string{
		`{"crossTool":{"enabled":true}}`:                             "",
		`{"crossTool":{"enabled":true,"categories":["sca","sast"]}}`: "",
		`{}`: "",
		`{"crossTool":{"enabled":true,"categories":["secret"]}}`:    "cannot be compared",
		`{"crossTool":{"enabled":true,"categories":["sca","sca"]}}`: "there twice",
		`{"scope":"tenant"}`:                        "unknown field",
		`{"crossTool":{"enabled":true,"rules":[]}}`: "unknown field",
		`{} {}`:                           "follows",
		`{"crossTool":{"enabled":"yes"}}`: "spec:",
	} {
		_, err := Parse([]byte(raw))
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
}
