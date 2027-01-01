package risk

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/cel-go/cel"

	"rampart/internal/domain"
)

// SLA is an SLA policy with its decision table compiled (D239).
type SLA struct {
	domain.SLAPolicy
	applies cel.Program // nil: the table is about every finding
	table   []cel.Program
}

// Decision is what the table says about one finding: when to act, and what for.
type Decision struct {
	Name   string `json:"name"`
	Title  string `json:"title,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Days is how long it may stay open. 0: the matrix says it, unless NoDeadline.
	Days       int  `json:"days,omitempty"`
	NoDeadline bool `json:"no_deadline,omitempty"`
}

// ParseSLAPolicy reads and checks the spec of an SLAPolicy, and compiles the conditions of its decisions.
func ParseSLAPolicy(raw []byte) (SLA, error) {
	p, err := domain.ParseSLAPolicySpec(raw)
	if err != nil || p.Decisions == nil {
		return SLA{SLAPolicy: p}, err
	}
	s := SLA{SLAPolicy: p}
	if p.Decisions.When != "" {
		if s.applies, err = compileCondition(p.Decisions.When); err != nil {
			return SLA{}, fmt.Errorf("decisions.when: %w", err)
		}
	}
	for _, d := range p.Decisions.Table {
		prog, err := compileCondition(d.When)
		if err != nil {
			return SLA{}, fmt.Errorf("decisions.table %s: when: %w", d.Name, err)
		}
		s.table = append(s.table, prog)
	}
	return s, nil
}

// Decide gives the first row of the table whose condition holds, or nil. A condition that fails gives none, and the matrix
// then says the deadline: to go on to the next row would answer with a less urgent one.
func (s SLA) Decide(in Input) (*Decision, error) {
	if len(s.table) == 0 {
		return nil, nil
	}
	act := in.activation()
	if s.applies != nil {
		if hit, err := holds(s.applies, act); err != nil || !hit {
			return nil, err
		}
	}
	for i, prog := range s.table {
		hit, err := holds(prog, act)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Decisions.Table[i].Name, err)
		}
		if hit {
			d := s.Decisions.Table[i]
			return &Decision{Name: d.Name, Title: d.Title, Reason: d.Reason, Days: d.Days, NoDeadline: d.NoDeadline}, nil
		}
	}
	return nil, nil
}

// DueOf is when a finding must be resolved: what its decision allows, else the matrix, and never later than CISA's own date
// when the policy keeps to it. Nil: it has no deadline.
func (s SLA) DueOf(d *Decision, band domain.Severity, criticality string, start time.Time, kevDue *time.Time) *time.Time {
	var due time.Time
	switch {
	case d != nil && d.NoDeadline:
	case d != nil && d.Days > 0:
		due = start.Add(time.Duration(d.Days) * 24 * time.Hour)
	default:
		due = s.Due(band, criticality, start, nil)
	}
	if s.KEVDueDate && kevDue != nil && !kevDue.IsZero() {
		if end := kevDue.Add(24 * time.Hour); due.IsZero() || end.Before(due) { // by the end of CISA's day, as in Due
			due = end
		}
	}
	if due.IsZero() {
		return nil
	}
	return &due
}

// compileCondition compiles a condition over finding, vuln and app, and runs it once with every field set, so a misspelt one is
// refused here and does not fail on every finding.
func compileCondition(text string) (cel.Program, error) {
	if celEnvErr != nil {
		return nil, celEnvErr
	}
	if strings.TrimSpace(text) == "" || len(text) > MaxWhenLen {
		return nil, fmt.Errorf("a CEL condition of at most %d characters is expected", MaxWhenLen)
	}
	ast, iss := celEnv.Compile(text)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return nil, fmt.Errorf("it must be true or false, not %s", ast.OutputType())
	}
	prog, err := celEnv.Program(ast, cel.CostLimit(CELCostLimit))
	if err != nil {
		return nil, err
	}
	if _, err := holds(prog, fullInput().activation()); err != nil {
		return nil, fmt.Errorf("%w (the fields are %s)", err, conditionFields)
	}
	return prog, nil
}

func holds(prog cel.Program, act map[string]any) (bool, error) {
	out, _, err := prog.Eval(act)
	if err != nil {
		return false, err
	}
	hit, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("it must be true or false, not %s", out.Type().TypeName())
	}
	return hit, nil
}
