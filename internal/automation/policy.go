// Package automation holds the automation policies (docs/06 section 5, D228): a CEL condition over a finding and what
// to do with one that matches. In simulate mode, the default, a match is recorded and nothing is changed.
package automation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

// Kind is how AutomationPolicy and ClusterAutomationPolicy are stored.
const Kind = "automation_policy"

// Limits: a policy runs once for every finding that a scan creates or changes.
const (
	MaxConditionLen = 8192
	CostLimit       = 10000 // per finding
	MaxPriority     = 1000
	MaxConnectors   = 10
	MaxMessageLen   = 1000
)

// The modes. A policy starts as a simulation, so what it would do can be read before it does it.
const (
	ModeSimulate = "simulate"
	ModeEnforce  = "enforce"
)

// The triggers.
const (
	TriggerCreated = "finding.created" // the first time a scan reports the finding
	TriggerUpdated = "finding.updated" // a later scan changed it, or its score
	// TriggerReopened is a fixed finding that a scan reports again. It is an update too.
	TriggerReopened = "finding.reopened"
	TriggerBreached = "finding.sla_breached" // its deadline passed
)

// Triggers are the triggers a policy may name.
var Triggers = []string{TriggerCreated, TriggerUpdated, TriggerReopened, TriggerBreached}

// Spec is the spec of an AutomationPolicy or a ClusterAutomationPolicy.
type Spec struct {
	Enabled     *bool    `json:"enabled,omitempty"`
	Description string   `json:"description,omitempty"`
	Mode        string   `json:"mode,omitempty"`     // simulate (the default) or enforce
	Triggers    []string `json:"triggers,omitempty"` // finding.created by default
	Priority    int      `json:"priority,omitempty"` // lower runs first; then by name
	Stop        bool     `json:"stop,omitempty"`     // after a match, no later policy looks at the finding
	Condition   string   `json:"condition"`
	Actions     Actions  `json:"actions"`
}

// Actions is what happens to a finding that matches. At least one is set.
type Actions struct {
	SetState    *SetState    `json:"setState,omitempty"`
	SetSeverity *SetSeverity `json:"setSeverity,omitempty"`
	AddTags     []string     `json:"addTags,omitempty"`
	SetOwner    string       `json:"setOwner,omitempty"` // the e-mail of a member of the tenant
	Notify      *Notify      `json:"notify,omitempty"`
	FailGate    *FailGate    `json:"failGate,omitempty"`
}

// Notify tells people, in one message for all the findings the policy matched in a scan. It is always shown in Rampart.
type Notify struct {
	// Connectors names the connectors to send it with. Without any, it goes to those whose routing takes the event
	// automation_policy, as every other message does.
	Connectors []string `json:"connectors,omitempty"`
	Message    string   `json:"message,omitempty"` // the first line of the text: what to do about it
}

// FailGate makes the CI gate of the build fail when the finding is new in it, whatever its severity.
type FailGate struct {
	Reason string `json:"reason"`
}

// SetState decides the finding, as a person would. The note is required: it is what an auditor reads.
type SetState struct {
	State           string `json:"state"`
	Justification   string `json:"justification,omitempty"` // of not_affected: one of the OpenVEX ones
	ImpactStatement string `json:"impactStatement,omitempty"`
	Note            string `json:"note"`
}

// SetSeverity overrides the severity of the tool.
type SetSeverity struct {
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
}

// states a policy may set. risk_accepted needs an owner and an expiry (docs/01 C5), fixed is what a scan says, and
// duplicate needs the other finding.
var states = []string{string(domain.StateOpen), string(domain.StateUnderInvestigation), string(domain.StateAffected), string(domain.StateNotAffected), string(domain.StateOutOfScope)}

// IsEnabled reports whether the policy is evaluated.
func (s Spec) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// Finding is the `finding` variable. It is a declared type, so a misspelt field is refused when the policy is applied.
// The names are those of the risk policy. A fact that is not known is empty, never guessed.
type Finding struct {
	Category       string   `cel:"category"`
	Severity       string   `cel:"severity"`
	ToolSeverity   string   `cel:"tool_severity"`
	RiskBand       string   `cel:"risk_band"`
	RiskScore      int64    `cel:"risk_score"`
	State          string   `cel:"state"`
	Scanner        string   `cel:"scanner"`
	RuleID         string   `cel:"rule_id"`
	Title          string   `cel:"title"`
	CWEs           []int64  `cel:"cwes"`
	Vulnerability  string   `cel:"vulnerability"` // the CVE or the advisory id
	KEV            bool     `cel:"kev"`
	Decision       string   `cel:"decision"` // of the SLA policy's decision table (D239)
	Track          string   `cel:"track"`
	File           string   `cel:"file"`
	Purl           string   `cel:"purl"`
	Image          string   `cel:"image"`
	FixedVersion   string   `cel:"fixed_version"` // empty when no fix is known
	Tags           []string `cel:"tags"`
	Owner          string   `cel:"owner"`
	Codeowners     []string `cel:"codeowners"`
	SecretVerified bool     `cel:"secret_verified"`
	Reopened       int64    `cel:"reopened"`
	AgeDays        int64    `cel:"age_days"` // whole days since a scan first reported it
}

// FindingOf is what a condition reads of a finding.
func FindingOf(f *domain.Finding, now time.Time) Finding {
	v := Finding{Category: string(f.Category), Severity: string(f.Severity), ToolSeverity: f.ToolSeverity, RiskBand: string(f.RiskBand),
		RiskScore: int64(f.RiskScore), State: string(f.State), Scanner: f.RuleScannerFamily, RuleID: f.RuleID, Title: f.Title,
		CWEs: make([]int64, 0, len(f.CWEs)), KEV: f.KEV, Decision: f.Decision, Track: f.Track, Image: f.Location.Image, Tags: orEmpty(f.Tags), Owner: f.Owner,
		Codeowners: orEmpty(f.Codeowners), SecretVerified: f.SecretVerified, Reopened: int64(f.ReopenedCount)}
	for _, c := range f.CWEs {
		v.CWEs = append(v.CWEs, int64(c))
	}
	if f.VulnerabilityID != nil {
		v.Vulnerability = *f.VulnerabilityID
	}
	if c := f.Location.Code; c != nil {
		v.File = c.FilePath
	}
	if p := f.Location.Package; p != nil {
		v.Purl, v.FixedVersion = p.Purl, p.FixedVersion
	}
	if d := now.Sub(f.FirstSeen); d > 0 && !f.FirstSeen.IsZero() {
		v.AgeDays = int64(d / (24 * time.Hour))
	}
	return v
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// ErrPolicy is a policy refused, with the reason in its message.
var ErrPolicy = errors.New("automation policy refused")

// Policy is a compiled policy.
type Policy struct {
	Spec Spec
	cond *Condition
}

// Condition is a compiled CEL condition over a finding and its application. Exceptions use the same one (D231).
type Condition struct{ prog cel.Program }

// Compile compiles a condition, and refuses one that reads a field that does not exist or is not true or false.
func Compile(text string) (*Condition, error) {
	if celEnvErr != nil {
		return nil, celEnvErr
	}
	if strings.TrimSpace(text) == "" || len(text) > MaxConditionLen {
		return nil, fmt.Errorf("condition must be a CEL condition of at most %d characters", MaxConditionLen)
	}
	ast, iss := celEnv.Compile(text)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("condition: %w", iss.Err())
	}
	// A field of `app` has no declared type, so a bare one is only known to be a boolean once it is read.
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return nil, fmt.Errorf("condition must be true or false, not %s", ast.OutputType())
	}
	prog, err := celEnv.Program(ast, cel.CostLimit(CostLimit))
	if err != nil {
		return nil, fmt.Errorf("condition: %w", err)
	}
	c := &Condition{prog: prog}
	// Run once with every field set: a misspelt field of `app` fails here and not on a finding.
	// Dynamic keys under app.attributes are absent from the synthetic probe and checked at runtime.
	if _, err := c.Match(probe, risk.FullAppInput()); err != nil && !risk.IsDynamicProbeMiss(text, err) {
		return nil, fmt.Errorf("condition: %w", err)
	}
	return c, nil
}

// Match evaluates the condition. An error is a condition that could not be decided, never a "no".
func (c *Condition) Match(f Finding, app risk.AppInput) (bool, error) {
	out, _, err := c.prog.Eval(map[string]any{"finding": f, "app": app.Activation()})
	if err != nil {
		return false, err
	}
	hit, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("the condition gave %s, not true or false", out.Type().TypeName())
	}
	return hit, nil
}

var celEnv, celEnvErr = newEnv()

func newEnv() (*cel.Env, error) {
	return cel.NewEnv(append(risk.AppVariable(),
		ext.NativeTypes(reflect.TypeOf(Finding{}), ext.ParseStructTags(true)),
		cel.Variable("finding", cel.ObjectType("automation.Finding")),
	)...)
}

// Parse reads a spec as JSON (the CRD's spec), fills the defaults, and refuses what could not be done.
func Parse(raw []byte) (*Policy, error) {
	refuse := func(format string, a ...any) (*Policy, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrPolicy}, a...)...)
	}
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return refuse("%v", err)
	}
	switch s.Mode {
	case "":
		s.Mode = ModeSimulate
	case ModeSimulate, ModeEnforce:
	default:
		return refuse("mode %q is not simulate or enforce", s.Mode)
	}
	if len(s.Triggers) == 0 {
		s.Triggers = []string{TriggerCreated}
	}
	for _, t := range s.Triggers {
		if !slices.Contains(Triggers, t) {
			return refuse("trigger %q is not one of %s", t, strings.Join(Triggers, ", "))
		}
	}
	if s.Actions.FailGate != nil && !slices.Contains(s.Triggers, TriggerCreated) && !slices.Contains(s.Triggers, TriggerReopened) {
		return refuse("failGate needs the trigger %s or %s: a gate looks at what is new in a build", TriggerCreated, TriggerReopened)
	}
	if s.Priority < 0 || s.Priority > MaxPriority {
		return refuse("priority must be from 0 to %d", MaxPriority)
	}
	if err := s.Actions.validate(); err != nil {
		return refuse("actions: %v", err)
	}
	cond, err := Compile(s.Condition)
	if err != nil {
		return refuse("%v", err)
	}
	return &Policy{Spec: s, cond: cond}, nil
}

var probe = Finding{Category: "sca", Severity: "high", ToolSeverity: "HIGH", RiskBand: "high", RiskScore: 700, State: "open", Scanner: "s", RuleID: "r", Title: "t",
	CWEs: []int64{79}, Vulnerability: "CVE-0000-0000", KEV: true, Decision: "act", Track: "main", File: "a/b.go", Purl: "pkg:npm/a@1.0.0", Image: "i", FixedVersion: "1.0.1",
	Tags: []string{"t"}, Owner: "a@example.com", Codeowners: []string{"@a"}, SecretVerified: true, Reopened: 1, AgeDays: 10}

func (a Actions) validate() error {
	if !a.changes() && a.Notify == nil && a.FailGate == nil {
		return errors.New("at least one action is needed")
	}
	if n := a.Notify; n != nil {
		if len(n.Connectors) > MaxConnectors {
			return fmt.Errorf("notify: at most %d connectors", MaxConnectors)
		}
		seen := map[string]bool{}
		for _, c := range n.Connectors {
			if strings.TrimSpace(c) == "" || seen[c] {
				return errors.New("notify: the connectors must be distinct names")
			}
			seen[c] = true
		}
		if len(n.Message) > MaxMessageLen {
			return fmt.Errorf("notify: the message is at most %d characters", MaxMessageLen)
		}
	}
	if g := a.FailGate; g != nil {
		if strings.TrimSpace(g.Reason) == "" || len(g.Reason) > MaxMessageLen {
			return fmt.Errorf("failGate needs a reason of at most %d characters: the pipeline shows it", MaxMessageLen)
		}
		if a.SetState != nil && !domain.FindingState(a.SetState.State).IsActive() {
			return fmt.Errorf("failGate and setState %s contradict each other: a finding that is decided does not fail the gate", a.SetState.State)
		}
	}
	if s := a.SetState; s != nil {
		if !slices.Contains(states, s.State) {
			return fmt.Errorf("setState: %q is not one of %s", s.State, strings.Join(states, ", "))
		}
		if strings.TrimSpace(s.Note) == "" {
			return errors.New("setState needs a note that says why")
		}
	}
	if !a.changes() {
		return nil
	}
	// The rules of a decision are those of a person's (D38). They are tried here on a finding that allows every one, so
	// a policy that could never be carried out is refused when it is applied.
	state := domain.StateOpen
	if a.SetState != nil && a.SetState.State == string(domain.StateOpen) {
		state = domain.StateOutOfScope
	}
	severity := domain.SeverityInfo // another one than the policy sets, or there would be nothing to change
	if a.SetSeverity != nil && domain.ParseSeverity(a.SetSeverity.Severity) == severity {
		severity = domain.SeverityHigh
	}
	try := &domain.Finding{ID: domain.NewID(), State: state, Severity: severity}
	if _, err := domain.ApplyTriage(try, a.Request(try), "policy:check", time.Unix(0, 0)); err != nil {
		return err
	}
	return nil
}

// changes reports whether an action changes the finding itself.
func (a Actions) changes() bool {
	return a.SetState != nil || a.SetSeverity != nil || len(a.AddTags) > 0 || strings.TrimSpace(a.SetOwner) != ""
}

// Request is the decision the actions make about f. Tags are added to those it has.
func (a Actions) Request(f *domain.Finding) domain.TriageRequest {
	var r domain.TriageRequest
	if s := a.SetState; s != nil {
		r.State, r.Justification, r.ImpactStatement, r.Note = domain.FindingState(s.State), s.Justification, s.ImpactStatement, s.Note
	}
	if s := a.SetSeverity; s != nil {
		r.Severity, r.SeverityReason = s.Severity, s.Reason
	}
	if len(a.AddTags) > 0 {
		tags := slices.Concat(f.Tags, a.AddTags)
		r.Tags = &tags
	}
	if o := strings.TrimSpace(a.SetOwner); o != "" {
		r.Owner = &o
	}
	return r
}

// On reports whether the policy looks at a finding for this trigger.
func (p *Policy) On(trigger string) bool { return slices.Contains(p.Spec.Triggers, trigger) }

// looksAt reports whether the policy looks at a finding for what happened to it.
func (p *Policy) looksAt(it Item) bool {
	return p.On(it.Trigger) || it.Reopened && p.On(TriggerReopened)
}

// Match evaluates the condition of the policy.
func (p *Policy) Match(f Finding, app risk.AppInput) (bool, error) { return p.cond.Match(f, app) }
