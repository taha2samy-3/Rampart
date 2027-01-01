package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/cel-go/cel"

	"rampart/internal/domain"
)

// TrackerSpec is a declarative tracker (docs/19 §6, D189): the requests that open a ticket and, optionally, find one by
// Rampart's label, comment on one, close one, open one again and check the credentials. Each is one templated HTTP request; what a
// ticket is called and where it lives are read from the answer with CEL.
type TrackerSpec struct {
	Create  *TrackerOp `json:"create"`
	Find    *TrackerOp `json:"find,omitempty"`
	Comment *TrackerOp `json:"comment,omitempty"`
	Close   *TrackerOp `json:"close,omitempty"`
	Reopen  *TrackerOp `json:"reopen,omitempty"`
	Check   *TrackerOp `json:"check,omitempty"`
}

// TrackerOp is one request and how to read its answer.
type TrackerOp struct {
	Request RequestSpec `json:"request"`
	// Expect is a CEL condition over `status` the answer must meet; default 2xx.
	Expect string `json:"expect,omitempty"`
	// Result reads the ticket from the answer (create and find only).
	Result *TrackerResult `json:"result,omitempty"`
}

// TrackerResult holds CEL expressions over `status` (int), `body` (the answer, decoded when it is JSON, else its text)
// and `config`. Each must give a string. For find, an empty key means no ticket carries the label.
type TrackerResult struct {
	Key string `json:"key"`
	URL string `json:"url,omitempty"`
}

// IssueFields are what create reads as {{ issue.<field> }}: the content the gRPC trackers receive (IssuePayload).
var IssueFields = []string{"id", "kind", "title", "body", "severity", "riskBand", "riskScore", "ruleId", "scanner",
	"vulnerabilityId", "location", "purl", "appName", "project", "url", "label"}

// ErrNotDeclared is what a tracker answers for an operation its package does not declare. The caller logs it; a
// ticket that could not be closed stays open in Rampart, so nobody is told it was closed.
var ErrNotDeclared = fmt.Errorf("integration package: the tracker does not declare this operation: %w", domain.ErrTrackerCannot)

// opReads are the roots each operation's templates may read besides config and secrets, and which of them carry
// text from findings (never allowed in a header).
var opReads = map[string]struct {
	reads map[string][]string
	text  []string
}{
	"create":  {map[string][]string{"issue": IssueFields}, []string{"issue"}},
	"find":    {map[string][]string{"issue": {"label"}}, nil},
	"comment": {map[string][]string{"ref": {"key"}, "comment": {"text"}}, []string{"comment"}},
	"close":   {map[string][]string{"ref": {"key"}}, nil},
	"reopen":  {map[string][]string{"ref": {"key"}}, nil},
	"check":   {map[string][]string{}, nil},
}

func (s *Spec) validateTracker(t templates) error {
	bad := func(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrInvalid}, a...)...) }
	if s.Tracker == nil || s.Tracker.Create == nil {
		return bad("tracker.create is required: the request that opens a ticket")
	}
	for name, op := range s.Tracker.ops() {
		if op == nil {
			continue
		}
		where := "tracker." + name
		if strings.TrimSpace(op.Request.URL) == "" {
			return bad("%s.request.url is required", where)
		}
		switch strings.ToUpper(op.Request.Method) {
		case "", "POST", "PUT", "PATCH", "GET", "DELETE":
		default:
			return bad("%s.request.method %q: GET, POST, PUT, PATCH or DELETE", where, op.Request.Method)
		}
		if m := strings.ToUpper(op.Request.Method); (m == "GET" || m == "DELETE") && (len(op.Request.JSON) > 0 || op.Request.Body != "") {
			return bad("%s.request: a %s has no body", where, m)
		}
		r := opReads[name]
		t.reads, t.textRoots = r.reads, r.text
		if err := t.checkRequest(where+".request", op.Request); err != nil {
			return err
		}
		if _, err := compileExpect(op.Expect); err != nil {
			return bad("%s.expect: %v", where, err)
		}
		switch name {
		case "create", "find":
			if op.Result == nil || strings.TrimSpace(op.Result.Key) == "" {
				return bad("%s.result.key is required: a CEL expression that gives the ticket's key, e.g. 'string(body.id)'", where)
			}
			if _, err := compileResult(op.Result.Key); err != nil {
				return bad("%s.result.key: %v", where, err)
			}
			if op.Result.URL != "" {
				if _, err := compileResult(op.Result.URL); err != nil {
					return bad("%s.result.url: %v", where, err)
				}
			}
		default:
			if op.Result != nil {
				return bad("%s.result: only create and find read a ticket from the answer", where)
			}
		}
	}
	return nil
}

func (t *TrackerSpec) ops() map[string]*TrackerOp {
	return map[string]*TrackerOp{"create": t.Create, "find": t.Find, "comment": t.Comment, "close": t.Close, "reopen": t.Reopen, "check": t.Check}
}

// compileResult compiles a result expression: it must be able to give a string.
func compileResult(expr string) (cel.Program, error) {
	env, err := cel.NewEnv(cel.Variable("status", cel.IntType), cel.Variable("body", cel.DynType),
		cel.Variable("config", cel.MapType(cel.StringType, cel.DynType)))
	if err != nil {
		return nil, err
	}
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	if out := ast.OutputType(); out != cel.StringType && out != cel.DynType {
		return nil, fmt.Errorf("%q gives %s, not a string; wrap it in string()", expr, out)
	}
	return env.Program(ast, cel.CostLimit(10000))
}

// Tracker opens and keeps tickets for one connector of a tracker package. It implements domain.Tracker.
type Tracker struct {
	name   string
	spec   *Spec
	vals   Values
	doer   Doer
	expect map[string]cel.Program
	result map[string][2]cel.Program // key, url
}

var _ domain.Tracker = (*Tracker)(nil)

// NewTracker binds a tracker package to a connector's name, config and secrets. Every declared secret must be supplied.
func NewTracker(name string, spec *Spec, config map[string]any, secrets map[string]string, doer Doer) (*Tracker, error) {
	if spec == nil || spec.Kind != "tracker" || spec.Tracker == nil {
		return nil, fmt.Errorf("%w: not a tracker package", ErrInvalid)
	}
	for _, n := range spec.SecretNames() {
		if strings.TrimSpace(secrets[n]) == "" {
			return nil, fmt.Errorf("%w: secret %q is declared by the package and not supplied by the connector", ErrInvalid, n)
		}
	}
	t := &Tracker{name: name, spec: spec, vals: Values{Config: config, Secrets: secrets}, doer: doer,
		expect: map[string]cel.Program{}, result: map[string][2]cel.Program{}}
	for op, o := range spec.Tracker.ops() {
		if o == nil {
			continue
		}
		prg, err := compileExpect(o.Expect)
		if err != nil {
			return nil, err
		}
		t.expect[op] = prg
		if o.Result != nil {
			var pair [2]cel.Program
			if pair[0], err = compileResult(o.Result.Key); err != nil {
				return nil, err
			}
			if o.Result.URL != "" {
				if pair[1], err = compileResult(o.Result.URL); err != nil {
					return nil, err
				}
			}
			t.result[op] = pair
		}
	}
	return t, nil
}

// Name is the connector's name.
func (t *Tracker) Name() string { return t.name }

// IssueValues are the {{ issue.* }} fields of a finding, as the gRPC trackers receive them.
func IssueValues(f *domain.Finding, appName, project, findingURL, label string) map[string]string {
	v := map[string]string{"appName": appName, "project": project, "url": findingURL, "label": label}
	if f == nil {
		return v
	}
	kind := "finding"
	switch f.Notice {
	case "attestation-renewal":
		kind = "attestation"
	case "finding-group":
		kind = "group"
	}
	v["id"], v["kind"], v["title"], v["body"] = f.ID.String(), kind, f.Title, f.Description
	v["severity"], v["riskBand"], v["riskScore"] = string(f.Severity), string(f.RiskBand), fmt.Sprint(f.RiskScore)
	v["ruleId"], v["scanner"], v["location"] = f.RuleID, f.RuleScannerFamily, f.Location.PrimaryPath()
	if f.VulnerabilityID != nil {
		v["vulnerabilityId"] = *f.VulnerabilityID
	}
	if f.Location.Package != nil {
		v["purl"] = f.Location.Package.Purl
	}
	return v
}

// IssueBuilder fills the issue fields of a finding; the connectors package sets it, as it knows the links and labels.
type IssueBuilder func(f *domain.Finding, appName string) map[string]string

// CreateWith opens a ticket from issue fields.
func (t *Tracker) CreateWith(ctx context.Context, issue map[string]string) (string, string, error) {
	key, link, err := t.call(ctx, "create", map[string]map[string]string{"issue": issue})
	if err != nil {
		return "", "", err
	}
	if key == "" {
		return "", "", fmt.Errorf("integration package: tracker.create.result.key gave an empty key")
	}
	return key, link, nil
}

// CreateIssue opens a ticket for a finding with the plain fields; a resolver wraps the tracker to add links and labels.
func (t *Tracker) CreateIssue(ctx context.Context, f *domain.Finding, appName string) (string, string, error) {
	return t.CreateWith(ctx, IssueValues(f, appName, "", "", ""))
}

// FindIssueByLabel finds the ticket carrying Rampart's label; without a find request it reports none, and the outbox
// then relies on its own record to avoid a second ticket.
func (t *Tracker) FindIssueByLabel(ctx context.Context, label string) (string, string, error) {
	if t.spec.Tracker.Find == nil {
		return "", "", nil
	}
	return t.call(ctx, "find", map[string]map[string]string{"issue": {"label": label}})
}

// Comment adds a comment to a ticket.
func (t *Tracker) Comment(ctx context.Context, ticketRef, comment string) error {
	if t.spec.Tracker.Comment == nil {
		return fmt.Errorf("%w: comment", ErrNotDeclared)
	}
	_, _, err := t.call(ctx, "comment", map[string]map[string]string{"ref": {"key": ticketRef}, "comment": {"text": comment}})
	return err
}

// Close closes a ticket.
func (t *Tracker) Close(ctx context.Context, ticketRef string) error {
	if t.spec.Tracker.Close == nil {
		return fmt.Errorf("%w: close", ErrNotDeclared)
	}
	_, _, err := t.call(ctx, "close", map[string]map[string]string{"ref": {"key": ticketRef}})
	return err
}

// Reopen opens a closed ticket again.
func (t *Tracker) Reopen(ctx context.Context, ticketRef string) error {
	if t.spec.Tracker.Reopen == nil {
		return fmt.Errorf("%w: reopen", ErrNotDeclared)
	}
	_, _, err := t.call(ctx, "reopen", map[string]map[string]string{"ref": {"key": ticketRef}})
	return err
}

// Check tests the credentials.
func (t *Tracker) Check(ctx context.Context) error {
	if t.spec.Tracker.Check == nil {
		return fmt.Errorf("%w: check", ErrNotDeclared)
	}
	_, _, err := t.call(ctx, "check", nil)
	return err
}

// maxAnswer bounds what a tracker's answer may hold for CEL to read.
const maxAnswer = 4 << 20

// maxRetryAfterSeconds caps remote Retry-After header delays to 24 hours to prevent time.Duration overflow.
const maxRetryAfterSeconds = 86400

// normalizeJSONNumbers converts decoded json.Number values into int64 when exact, preserving large integer
// ticket IDs above 2^53 without float64 rounding, exact strings for integers outside int64, and float64 for decimals.
func normalizeJSONNumbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		s := string(x)
		if !strings.ContainsAny(s, ".eE") {
			if i, err := x.Int64(); err == nil {
				return i
			}
			return s
		}
		if f, err := x.Float64(); err == nil {
			return f
		}
		return s
	case map[string]any:
		for k, e := range x {
			x[k] = normalizeJSONNumbers(e)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = normalizeJSONNumbers(e)
		}
		return x
	default:
		return v
	}
}

// call renders one operation's request, sends it, checks the answer and, for create and find, reads the ticket.
// A status the package does not expect is a domain.TrackerError, so a 4xx stops retries as for every tracker.
func (t *Tracker) call(ctx context.Context, op string, other map[string]map[string]string) (string, string, error) {
	o := t.spec.Tracker.ops()[op]
	v := t.vals
	v.Other = other
	req, err := buildRequest(ctx, o.Request, v, t.spec.Egress, t.doer, "rampart-tracker")
	if err != nil {
		return "", "", err
	}
	raw, status, header, err := t.doer.Do(req)
	if err != nil {
		return "", "", safeTransportError(err)
	}
	out, _, err := t.expect[op].Eval(map[string]any{"status": int64(status)})
	if err != nil {
		return "", "", err
	}
	if ok, _ := out.Value().(bool); !ok {
		var wait int
		if ra := strings.TrimSpace(header.Get("Retry-After")); ra != "" {
			w, werr := strconv.Atoi(ra)
			if errors.Is(werr, strconv.ErrRange) && !strings.HasPrefix(ra, "-") {
				wait = maxRetryAfterSeconds
			} else if werr == nil && w > 0 {
				wait = min(w, maxRetryAfterSeconds)
			}
		}
		return "", "", &domain.TrackerError{Status: status, Message: fmt.Sprintf("the answer to tracker.%s did not meet its expect", op), RetryAfter: time.Duration(wait) * time.Second}
	}
	pair, reads := t.result[op]
	if !reads {
		return "", "", nil
	}
	if len(raw) > maxAnswer {
		return "", "", fmt.Errorf("integration package: the answer to tracker.%s is over %d bytes", op, maxAnswer)
	}
	var body any = string(raw)
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err == nil {
		var trailing any
		if derr := dec.Decode(&trailing); derr == io.EOF {
			body = normalizeJSONNumbers(doc)
		}
	}
	cfg := t.vals.Config
	if cfg == nil {
		cfg = map[string]any{}
	}
	act := map[string]any{"status": int64(status), "body": body, "config": cfg}
	str := func(p cel.Program, what string) (string, error) {
		if p == nil {
			return "", nil
		}
		val, _, err := p.Eval(act)
		if err != nil {
			return "", fmt.Errorf("integration package: tracker.%s.result.%s: %v", op, what, err)
		}
		s, ok := val.Value().(string)
		if !ok {
			return "", fmt.Errorf("integration package: tracker.%s.result.%s gave %T, not a string", op, what, val.Value())
		}
		return s, nil
	}
	key, err := str(pair[0], "key")
	if err != nil {
		return "", "", err
	}
	link, err := str(pair[1], "url")
	if err != nil {
		return "", "", err
	}
	if link != "" {
		if u, perr := url.Parse(link); perr != nil || (u.Scheme != "https" && u.Scheme != "http") {
			link = "" // a link Rampart shows must be a web address; anything else is dropped, not shown
		}
	}
	return key, link, nil
}

// buildRequest renders a request: the url must be https (or http for a test receiver) and reach a declared host.
// Values from findings, tickets and comments are percent-encoded where they land in the url, so a label or a key
// cannot add a path, a query or another host; config and secrets are written as given (they hold the base url).
func buildRequest(ctx context.Context, r RequestSpec, v Values, egress []string, doer Doer, agent string) (*http.Request, error) {
	raw := v.renderURL(r.URL)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: the rendered url is not a url", ErrInvalid)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !allowHTTP(doer)) {
		return nil, fmt.Errorf("%w: the url must be https", ErrInvalid)
	}
	if !hostAllowed(u.Hostname(), egress) {
		return nil, fmt.Errorf("%w: %s (declared: %s)", ErrEgress, u.Hostname(), strings.Join(egress, ", "))
	}
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = http.MethodPost
	}
	var body []byte
	contentType := ""
	switch {
	case len(r.JSON) > 0:
		var doc any
		_ = json.Unmarshal(r.JSON, &doc) // validated at Parse
		doc = walkStrings(doc, v.render)
		if body, err = json.Marshal(doc); err != nil {
			return nil, err
		}
		contentType = "application/json"
	case r.Body != "":
		body, contentType = []byte(v.render(r.Body)), "text/plain; charset=utf-8"
	}
	var rd *bytes.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	var req *http.Request
	if rd != nil {
		req, err = http.NewRequestWithContext(ctx, method, u.String(), rd)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	}
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", agent)
	for k, h := range r.Headers {
		req.Header.Set(k, v.render(h))
	}
	return req, nil
}
