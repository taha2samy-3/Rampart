package sbom

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"rampart/internal/domain"
	"rampart/internal/graph"
	"rampart/internal/normalize"
	"rampart/internal/wasmcache"
)

// An SBOM reader turns one SBOM document into assets: the components, the dependency edges and the document
// metadata. By default it produces no findings: matching components against vulnerability data is the job of the
// matcher and of the external analyzers. A reader whose spec sets options.extractVulnerabilities (default false) also
// emits the vulnerabilities the document itself states (a CycloneDX VDR), which become findings (D131).
//
// The module reads the document on stdin and writes one JSON object per line on stdout:
//
//	{"type":"metadata","format":"CycloneDX","spec_version":"1.5","serial_number":"...","root_ref":"..."}
//	{"type":"component","ref":"...","name":"...","version":"...","purl":"...","purl_base":"...","scope":"...","licenses":[],"hashes":{},"is_root":false,
//	 "cpe":"cpe:2.3:...","supplier":"...","authors":["..."],"publisher":"...","copyright":"...","component_type":"library",
//	 "external_refs":[{"type":"vcs","url":"https://..."}]}
//	{"type":"edge","from":"...","to":"...","direct":true}
//	{"type":"vulnerability","id":"CVE-...","affected_ref":"...","severity":"high","score":7.5,"vector":"...","cwes":[79],"source":"NVD","aliases":[],"description":"..."}
//
// A vulnerability line is written only when the host sets EXTRACT_VULNERABILITIES=true in the module's environment; the
// host ignores one it did not ask for.
//
// A line of another type is ignored, so a newer module can add events without breaking an older host.
//
// The identity keys of a component line (cpe to external_refs) are contract version 2 (domain.SBOMReaderContract, docs/54
// W7). Each is optional: a module that does not write them gives components without them, and the host fills in none.
// What a module writes is cleaned (domain.CleanIdentityText and the others): a component_type that is not a CycloneDX
// type, a CPE that is not one, or a reference that is not an http(s), git or ssh address is dropped, not stored.

const (
	// maxEventLine is the longest line the host accepts from a module.
	maxEventLine = 10 << 20
	// Cumulative output byte budget and per-class counts bound host memory regardless of line size.
	maxTotalOutputBytes = 128 << 20
	maxComponents       = 250_000
	maxEdges            = 1_000_000
	maxVulnerabilities  = 100_000
	maxVEXStatements    = 100_000
	// DefaultMemoryMB is the memory a module may use when its spec sets no limit.
	DefaultMemoryMB = 1024
	// DefaultTimeout is how long a module may run when its spec omits limits.timeoutSeconds.
	DefaultTimeout = 2 * time.Minute
	// MaxTimeout is the platform ceiling for limits.timeoutSeconds.
	MaxTimeout = 10 * time.Minute
	// stderrTail is how much of a module's stderr goes into an error message.
	stderrTail = 2048
)

// ErrNoModule is returned when the module a format needs is not available.
var ErrNoModule = errors.New("sbom: no wasm module for the format")

// readers keeps the compiled SBOM and VEX readers: about 25 MB each.
var readers = wasmcache.New(6)

// Limits bound one run of a module.
type Limits struct {
	MaxMemoryMB int
	Timeout     time.Duration
	// ExtractVulnerabilities asks the module for the vulnerabilities the document states (the spec option of the same name).
	ExtractVulnerabilities bool
	// ExtractVEX asks the module for the VEX exploitability statements the document states (the spec option of the same name).
	ExtractVEX bool
}

func (l Limits) withDefaults() Limits {
	if l.MaxMemoryMB <= 0 {
		l.MaxMemoryMB = DefaultMemoryMB
	}
	if l.MaxMemoryMB > 4095 { // a 32-bit module cannot address more
		l.MaxMemoryMB = 4095
	}
	if l.Timeout <= 0 {
		l.Timeout = DefaultTimeout
	}
	if l.Timeout > MaxTimeout {
		l.Timeout = MaxTimeout
	}
	return l
}

// Result is what a reader returns.
type Result struct {
	SBOM       *domain.SBOM
	Components []domain.SBOMComponent
	Edges      []domain.DependencyEdge
	// Vulnerabilities are the ones the document states, only when the run asked for them.
	Vulnerabilities []Vulnerability
	// VEXStatements are the exploitability statements the document states, only when the run asked for them.
	VEXStatements []VEXStatement
}

// VEXStatement is one vulnerability exploitability assertion a document states.
type VEXStatement struct {
	VulnerabilityID string
	Aliases         []string
	Purl            string
	PurlBase        string
	AffectedRef     string
	Status          domain.FindingState // not_affected, affected, fixed, under_investigation
	Justification   string
	Impact          string
	Action          string
	Timestamp       time.Time
}

// Vulnerability is one vulnerability a document states about one component (a CycloneDX VDR entry).
type Vulnerability struct {
	ID          string
	Source      string
	Severity    string
	Score       float64
	Vector      string
	CWEs        []int
	AffectedRef string
	Description string
	Detail      string
	Aliases     []string
}

// run executes a module on one document. It is the only place an SBOM module is run.
//
// The run fails, and returns nothing, when the module does not compile, traps, exits with a non-zero code, exceeds
// its limits, writes a line that is not valid JSON, or writes a component or an edge that names nothing. A reader
// that half-works must not store half of an inventory as if it were the whole.
func run(ctx context.Context, code []byte, r io.Reader, name string, lim Limits) (*Result, error) {
	if len(code) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoModule, name)
	}
	lim = lim.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()

	cfg := readers.Config(wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(uint32(lim.MaxMemoryMB) * 16)) // one page is 64 KiB
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	defer func() { _ = rt.Close(context.WithoutCancel(ctx)) }()
	wasi_snapshot_preview1.MustInstantiate(ctx, rt)

	compiled, err := readers.Compile(ctx, rt, code)
	if err != nil {
		return nil, fmt.Errorf("%w: compiling %s: %v", ErrWasmExecution, name, err)
	}
	defer func() { _ = compiled.Close(context.WithoutCancel(ctx)) }()

	outReader, outWriter := io.Pipe()
	var stderr tailBuffer
	modConfig := wazero.NewModuleConfig().
		WithStdin(r).
		WithStdout(outWriter).
		WithStderr(&stderr).
		WithArgs(name)
	if lim.ExtractVulnerabilities {
		modConfig = modConfig.WithEnv("EXTRACT_VULNERABILITIES", "true")
	}
	if lim.ExtractVEX {
		modConfig = modConfig.WithEnv("EXTRACT_VEX", "true")
	}

	execErr := make(chan error, 1)
	go func() {
		_, err := rt.InstantiateModule(ctx, compiled, modConfig)
		_ = outWriter.Close()
		execErr <- err
	}()

	res, readErr := readEventsCtx(ctx, outReader, lim)
	// Stop the module if the host gave up first, so its goroutine does not block on a full pipe.
	_ = outReader.CloseWithError(io.ErrClosedPipe)
	modErr := <-execErr

	if readErr != nil && !errors.Is(readErr, io.ErrClosedPipe) && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("%w: %s: %v", ErrWasmExecution, name, readErr)
	}
	if modErr != nil && !exitedZero(modErr) {
		msg := modErr.Error()
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			msg = fmt.Sprintf("the module ran longer than %s", lim.Timeout)
		case strings.Contains(msg, "memory"):
			msg = fmt.Sprintf("the module needs more than %d MB", lim.MaxMemoryMB)
		}
		if tail := stderr.String(); tail != "" {
			msg += " | stderr: " + tail
		}
		return nil, fmt.Errorf("%w: %s: %s", ErrWasmExecution, name, msg)
	}
	if readErr != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrWasmExecution, name, readErr)
	}
	return res, nil
}

// exitedZero reports whether a module ended by proc_exit(0), which wazero reports as an error value.
func exitedZero(err error) bool {
	var ee interface{ ExitCode() uint32 }
	return errors.As(err, &ee) && ee.ExitCode() == 0
}

// readEvents reads the event lines of a module and builds the result.
func readEvents(r io.Reader, lim Limits) (*Result, error) {
	return readEventsCtx(context.Background(), r, lim)
}

func readEventsCtx(ctx context.Context, r io.Reader, lim Limits) (*Result, error) {
	res := &Result{SBOM: &domain.SBOM{ID: domain.NewID(), CreatedAt: time.Now().UTC()}}
	sawMetadata := false
	totalBytes := 0
	componentRootRef := ""
	usedRefs := map[string]bool{}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxEventLine)
	line := 0
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		totalBytes += len(b)
		if totalBytes > maxTotalOutputBytes {
			return nil, fmt.Errorf("line %d: module output exceeds %d bytes", line, maxTotalOutputBytes)
		}
		var ev event
		if err := json.Unmarshal(b, &ev); err != nil {
			return nil, fmt.Errorf("line %d is not valid JSON: %v", line, err)
		}
		switch ev.Type {
		case "metadata":
			sawMetadata = true
			if ev.Format != "" {
				res.SBOM.Format = ev.Format
			}
			if ev.SpecVersion != "" {
				res.SBOM.SpecVersion = ev.SpecVersion
			}
			if ev.SerialNumber != "" {
				res.SBOM.Serial = ev.SerialNumber
			}
			if ev.RootRef != "" {
				res.SBOM.RootComponent = ev.RootRef
			}
		case "component":
			if len(res.Components) >= maxComponents {
				return nil, fmt.Errorf("line %d: component count exceeds %d", line, maxComponents)
			}
			if ev.Ref == "" && ev.Purl == "" && ev.Name == "" {
				return nil, fmt.Errorf("line %d: a component has no ref, purl or name", line)
			}
			ref := ev.Ref
			if ref == "" {
				base := ev.Purl
				if base == "" && ev.Name != "" && ev.Version != "" {
					base = ev.Name + "@" + ev.Version
				}
				if base == "" {
					base = ev.Name
				}
				if base == "" {
					base = fmt.Sprintf("component-%d", len(res.Components)+1)
				}
				ref = base
				for n := 2; usedRefs[ref]; n++ {
					ref = fmt.Sprintf("%s#%d", base, n)
				}
			}
			usedRefs[ref] = true
			if ev.IsRoot {
				if componentRootRef != "" && componentRootRef != ref {
					return nil, fmt.Errorf("line %d: multiple components declare is_root (%q and %q)", line, componentRootRef, ref)
				}
				componentRootRef = ref
			}
			res.Components = append(res.Components, domain.SBOMComponent{
				Ref: ref, Name: ev.Name, Version: ev.Version, Purl: ev.Purl, PurlBase: ev.PurlBase,
				Scope: ev.Scope, Licenses: nonEmpty(ev.Licenses), Hashes: ev.Hashes,
				CPE: domain.CleanCPE(ev.CPE), Supplier: domain.CleanIdentityText(ev.Supplier), Authors: domain.CleanAuthors(identityStrings(ev.Authors)),
				Publisher: domain.CleanIdentityText(ev.Publisher), Copyright: domain.CleanIdentityText(ev.Copyright),
				Type: domain.ComponentType(ev.ComponentType), ExternalRefs: domain.CleanExternalRefs(identityRefs(ev.ExternalRefs)),
			})
		case "edge":
			if len(res.Edges) >= maxEdges {
				return nil, fmt.Errorf("line %d: edge count exceeds %d", line, maxEdges)
			}
			if ev.From == "" || ev.To == "" {
				return nil, fmt.Errorf("line %d: an edge needs both from and to", line)
			}
			res.Edges = append(res.Edges, domain.DependencyEdge{FromRef: ev.From, ToRef: ev.To})
		case "vulnerability":
			if !lim.ExtractVulnerabilities {
				continue // not asked for: ignored, like any line of a type the host does not use
			}
			if len(res.Vulnerabilities) >= maxVulnerabilities {
				return nil, fmt.Errorf("line %d: vulnerability count exceeds %d", line, maxVulnerabilities)
			}
			if ev.ID == "" || ev.AffectedRef == "" {
				return nil, fmt.Errorf("line %d: a vulnerability needs an id and the component it affects", line)
			}
			res.Vulnerabilities = append(res.Vulnerabilities, Vulnerability{
				ID: ev.ID, Source: ev.Source, Severity: ev.Severity, Score: ev.Score, Vector: ev.Vector, CWEs: ev.CWEs,
				AffectedRef: ev.AffectedRef, Description: ev.Description, Detail: ev.Detail, Aliases: nonEmpty(ev.Aliases),
			})
		case "vex_statement":
			if !lim.ExtractVEX {
				continue // not asked for: ignored
			}
			if len(res.VEXStatements) >= maxVEXStatements {
				return nil, fmt.Errorf("line %d: vex_statement count exceeds %d", line, maxVEXStatements)
			}
			vuln := ev.Vulnerability
			if vuln == "" {
				vuln = ev.ID
			}
			if vuln == "" {
				return nil, fmt.Errorf("line %d: a vex_statement needs a vulnerability identifier", line)
			}
			purl := ev.Purl
			purlBase := ev.PurlBase
			if purl != "" && purlBase == "" {
				if _, base, err := normalize.CanonicalPURL(purl); err == nil {
					purlBase = base
				}
			}
			t := parseVEXTime(ev.Timestamp)
			res.VEXStatements = append(res.VEXStatements, VEXStatement{
				VulnerabilityID: vuln,
				Aliases:         nonEmpty(ev.Aliases),
				Purl:            purl,
				PurlBase:        purlBase,
				AffectedRef:     ev.AffectedRef,
				Status:          domain.FindingState(ev.Status),
				Justification:   ev.Justification,
				Impact:          ev.ImpactStatement,
				Action:          ev.ActionStatement,
				Timestamp:       t,
			})
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		return nil, fmt.Errorf("reading the module output: %v", err)
	}

	if !sawMetadata && len(res.Components) == 0 && len(res.VEXStatements) == 0 {
		// A module that recognises its format always says so; silence means it found nothing it knows in the document.
		return nil, errors.New("the module found nothing it recognises in the document: it is not in this format")
	}
	if componentRootRef != "" {
		if res.SBOM.RootComponent != "" && res.SBOM.RootComponent != componentRootRef {
			return nil, fmt.Errorf("conflicting root declarations: metadata.root_ref=%q, component is_root=%q", res.SBOM.RootComponent, componentRootRef)
		}
		if res.SBOM.RootComponent == "" {
			res.SBOM.RootComponent = componentRootRef
		}
	}
	if len(res.Components) > 0 {
		view := graph.BuildViewContext(ctx, res.Components, res.Edges, res.SBOM.RootComponent, nil)
		direct := make(map[string]bool, len(view.Nodes))
		for _, n := range view.Nodes {
			direct[n.ID] = n.Direct
		}
		refToPurl := make(map[string]string, len(res.Components))
		for i := range res.Components {
			res.Components[i].Direct = direct[graph.ComponentID(res.Components[i])]
			if res.Components[i].Ref != "" && res.Components[i].Purl != "" {
				refToPurl[res.Components[i].Ref] = res.Components[i].Purl
			}
		}
		for i := range res.VEXStatements {
			st := &res.VEXStatements[i]
			if st.Purl == "" && st.AffectedRef != "" {
				if p, ok := refToPurl[st.AffectedRef]; ok {
					st.Purl = p
				} else if strings.HasPrefix(st.AffectedRef, "pkg:") {
					st.Purl = st.AffectedRef
				}
			}
			if st.Purl != "" && st.PurlBase == "" {
				if _, base, err := normalize.CanonicalPURL(st.Purl); err == nil {
					st.PurlBase = base
				}
			}
		}
	}
	res.SBOM.ComponentCount = len(res.Components)
	res.SBOM.Dependencies = res.Edges
	return res, nil
}

func parseVEXTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// event is one line of module output; fields not used by a type stay empty.
type event struct {
	Type         string            `json:"type"`
	Format       string            `json:"format"`
	SpecVersion  string            `json:"spec_version"`
	SerialNumber string            `json:"serial_number"`
	RootRef      string            `json:"root_ref"`
	Ref          string            `json:"ref"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Purl         string            `json:"purl"`
	PurlBase     string            `json:"purl_base"`
	Scope        string            `json:"scope"`
	IsRoot       bool              `json:"is_root"`
	Licenses     []string          `json:"licenses"`
	Hashes       map[string]string `json:"hashes"`
	From         string            `json:"from"`
	To           string            `json:"to"`
	Direct       bool              `json:"direct"`

	// component identity (contract version 2)
	CPE           string          `json:"cpe"`
	Supplier      string          `json:"supplier"`
	Authors       json.RawMessage `json:"authors"` // a list of names; read leniently (identityStrings)
	Publisher     string          `json:"publisher"`
	Copyright     string          `json:"copyright"`
	ComponentType string          `json:"component_type"`
	ExternalRefs  json.RawMessage `json:"external_refs"` // a list of {type, url}; read leniently (identityRefs)

	// vulnerability
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Severity    string   `json:"severity"`
	Score       float64  `json:"score"`
	Vector      string   `json:"vector"`
	CWEs        []int    `json:"cwes"`
	AffectedRef string   `json:"affected_ref"`
	Description string   `json:"description"`
	Detail      string   `json:"detail"`
	Aliases     []string `json:"aliases"`

	// vex_statement
	Vulnerability   string `json:"vulnerability"`
	Status          string `json:"status"`
	Justification   string `json:"justification"`
	ImpactStatement string `json:"impact_statement"`
	ActionStatement string `json:"action_statement"`
	Timestamp       string `json:"timestamp"`
}

// identityStrings reads the authors of a component: a list of names, or one name. Anything else is dropped rather than
// failing the whole SBOM: the identity keys are optional, and a reader that writes one wrongly loses that key only.
func identityStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	return nil
}

// identityRefs reads the external references of a component, with the same leniency: an entry that is not an object
// with a type and a url is dropped.
func identityRefs(raw json.RawMessage) []domain.ExternalRef {
	if len(raw) == 0 {
		return nil
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var out []domain.ExternalRef
	for _, it := range items {
		var r domain.ExternalRef
		if json.Unmarshal(it, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func nonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// tailBuffer keeps the last bytes written to it, so a chatty module cannot fill memory with its stderr.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > stderrTail {
		t.b = t.b[len(t.b)-stderrTail:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return strings.TrimSpace(string(t.b)) }
