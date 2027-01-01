package wasm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
	"gopkg.in/yaml.v3"

	"rampart/internal/domain"
	"rampart/internal/integrations"
	"rampart/internal/wasmcache"
	"rampart/internal/wasmstore"
)

var (
	ErrInvalidWasmSpec = errors.New("wasm: invalid parser specification")
	ErrWasmExecution   = errors.New("wasm: execution error")

	// compiled keeps the parsers a server is likely to use at the same time: about 25 MB each.
	compiled = wasmcache.New(16)
)

func init() {
	integrations.WasmParserLoader = func(name string, raw []byte) (integrations.ParserContract, error) {
		p, err := NewWasmParserFromSpec(name, raw, nil)
		if err != nil {
			return nil, err // not a typed nil inside a non-nil interface
		}
		return p, nil
	}
}

// recordErrorPrefix starts the line a guest writes for a record it could not read.
var recordErrorPrefix = []byte(`{"__record_error"`)

// scannerPrefix starts the line that names a tool whose results the report holds (D226).
var scannerPrefix = []byte(`{"__scanner"`)

// WasmParserSpec defines the configuration for a WASM-based parser.
type WasmParserSpec struct {
	Name        string `yaml:"name"`
	Version     string `yaml:"version"`
	Family      string `yaml:"family"`
	Category    string `yaml:"category"`
	Description string `yaml:"description"`
	Source      struct {
		OCI    string `yaml:"oci"`
		File   string `yaml:"file"`
		Base64 string `yaml:"base64"`
	} `yaml:"source"`
	Detect domain.DetectSpec `yaml:"detect"`
	Limits struct {
		MaxMemoryMB    int `yaml:"maxMemoryMB"`
		TimeoutSeconds int `yaml:"timeoutSeconds"`
	} `yaml:"limits"`
}

// WasmParser implements integrations.ParserContract using wazero WebAssembly engine.
type WasmParser struct {
	spec     WasmParserSpec
	desc     integrations.Descriptor
	wasmCode []byte
}

// NewWasmParserFromSpec creates a WasmParser from YAML or JSON manifest.
// wasmBinary is optional; if nil, it attempts to load from spec.Source.File or OCI cache.
func NewWasmParserFromSpec(name string, raw []byte, wasmBinary []byte) (*WasmParser, error) {
	var manifest struct {
		Metadata struct {
			Name string `yaml:"name" json:"name"`
		} `yaml:"metadata" json:"metadata"`
		Spec WasmParserSpec `yaml:"spec" json:"spec"`
	}

	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidWasmSpec, err)
	}

	spec := manifest.Spec
	if spec.Name == "" {
		spec.Name = manifest.Metadata.Name
	}
	if spec.Name == "" {
		spec.Name = name
	}
	if spec.Source.OCI == "" && spec.Source.File == "" && len(wasmBinary) == 0 {
		return nil, fmt.Errorf("%w: source.oci or source.file is required", ErrInvalidWasmSpec)
	}

	// The module comes from the store (docs/35 B1): checked against the digest table when one is in force. A file named in
	// the resource is read only without a table: a resource must not make the server read an arbitrary path.
	code := wasmBinary
	store := wasmstore.Default()
	if len(code) == 0 && spec.Source.File != "" && !store.Strict() {
		data, err := os.ReadFile(spec.Source.File)
		if err != nil {
			return nil, fmt.Errorf("wasm: reading source file %q: %w", spec.Source.File, err)
		}
		code = data
	}
	if len(code) == 0 {
		data, _, err := store.Load(spec.Name)
		switch {
		case err == nil:
			code = data
		case errors.Is(err, wasmstore.ErrNotFound):
			// left empty: Parse says the bytecode is not loaded, with the name
		default:
			return nil, fmt.Errorf("wasm: %w", err)
		}
	}

	desc := integrations.Descriptor{
		ID:           "wasm:" + spec.Name,
		Name:         spec.Name + " (WASM)",
		Kind:         integrations.KindParser,
		Category:     spec.Category,
		Version:      spec.Version,
		SupportLevel: integrations.SupportCommunity,
		Description:  spec.Description,
	}

	return &WasmParser{
		spec:     spec,
		desc:     desc,
		wasmCode: code,
	}, nil
}

// SetWasmCode allows updating or loading the compiled bytecode (e.g. after pulling from offline OCI registry).
func (p *WasmParser) SetWasmCode(code []byte) {
	p.wasmCode = code
}

func (p *WasmParser) Descriptor() integrations.Descriptor {
	return p.desc
}

func (p *WasmParser) Detect(head []byte, filename string, contentType string) int {
	return p.spec.Detect.Score(head, filename, contentType)
}

func (p *WasmParser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		if len(p.wasmCode) == 0 {
			yield(domain.RawFinding{}, fmt.Errorf("%w: wasm bytecode not loaded for %s", ErrWasmExecution, p.spec.Name))
			return
		}

		careful := integrations.IsCareful(ctx)
		limits := limitsOf(p.spec.Limits.MaxMemoryMB, p.spec.Limits.TimeoutSeconds, careful)
		ctx, clock := startClock(ctx, limits.time)
		defer clock.stop()

		// Initialize wazero runtime with zero network, cached compilation, and sandboxed memory. Looking at every turn of every loop makes a
		// parser five times slower, so it is done only for a report whose first reading did not end (D285).
		cfg := compiled.Config(wazero.NewRuntimeConfig().
			WithCloseOnContextDone(careful).
			WithMemoryLimitPages(uint32(limits.memoryMB) * 16)) // one page is 64 KiB
		rt := wazero.NewRuntimeWithConfig(ctx, cfg)
		defer func() { _ = rt.Close(context.WithoutCancel(ctx)) }()

		// Instantiate WASI snapshot preview 1
		wasi_snapshot_preview1.MustInstantiate(ctx, rt)

		// Compile the WebAssembly module
		module, err := compiled.Compile(ctx, rt, p.wasmCode)
		if err != nil {
			yield(domain.RawFinding{}, fmt.Errorf("%w: compiling wasm module: %v", ErrWasmExecution, err))
			return
		}
		defer func() { _ = module.Close(context.WithoutCancel(ctx)) }()

		// Set up standard streaming IO:
		// Stdin: Report input stream
		// Stdout: Newline-delimited JSON findings stream
		outReader, outWriter := io.Pipe()
		var stderrBuf tail

		modConfig := wazero.NewModuleConfig().
			WithStdin(guarded{c: clock, r: r}).
			WithStdout(guarded{c: clock, w: outWriter}).
			WithStderr(guarded{c: clock, w: &stderrBuf}).
			WithNanotime(clock.nanotime, sys.ClockResolution(time.Microsecond)).
			WithArgs(p.spec.Name)
		if pc.RecordError != nil {
			// The guest reports a record it cannot read as a `{"__record_error": {...}}` line and goes on, instead of
			// stopping the report at it (docs/16 D13). Without this the guest stops at the first bad record, as before.
			modConfig = modConfig.WithEnv("RAMPART_RECORD_ERRORS", "1")
		}
		if pc.Scanner != nil {
			// A module that knows it names the tool in a `{"__scanner": "semgrep", "version": "1.99.0"}` line, also when there are no findings.
			modConfig = modConfig.WithEnv("RAMPART_SCANNERS", "1")
		}

		var modErr error
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			defer func() { _ = outWriter.Close() }()
			_, modErr = rt.InstantiateModule(ctx, module, modConfig)
		}()
		// The module has to end before its runtime is closed: closing frees the memory and the code that the module is still using. A module
		// that is still working ends at its next call of the server, or at its next loop when it is read carefully.
		defer func() {
			clock.stop()
			_ = outReader.Close()
			<-ended
		}()

		// Read output stream line by line
		scanner := bufio.NewScanner(outReader)
		// Support up to 1MB line length for findings with large snippets or descriptions
		buf := make([]byte, 64*1024)
		scanner.Buffer(buf, 1024*1024)

		reportErr := func(where, msg string) bool {
			re := domain.RecordError{
				Where:   where,
				Message: msg,
			}
			if pc.RecordError != nil {
				pc.RecordError(re)
				return true
			}
			yield(domain.RawFinding{}, fmt.Errorf("%w: %s: %s", ErrWasmExecution, re.Where, re.Message))
			return false
		}

		lineNum := 0
		foundCount := 0
		for clock.waits(scanner.Scan) {
			lineNum++
			line := scanner.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}

			if bytes.HasPrefix(line, recordErrorPrefix) {
				var env struct {
					RecordError struct {
						Where string `json:"where"`
						Code  string `json:"code"`
					} `json:"__record_error"`
				}
				if err := json.Unmarshal(line, &env); err != nil {
					if !reportErr(fmt.Sprintf("wasm.stdout:line %d", lineNum), "malformed record_error envelope emitted by parser") {
						return
					}
					continue
				}
				where := strings.TrimSpace(env.RecordError.Where)
				if where == "" || len(where) > 128 {
					where = fmt.Sprintf("wasm.stdout:line %d", lineNum)
				}
				if !reportErr(where, recordReason(env.RecordError.Code)) {
					return
				}
				continue
			}

			if bytes.HasPrefix(line, scannerPrefix) {
				var env struct {
					Scanner string `json:"__scanner"`
					Version string `json:"version"`
				}
				if err := json.Unmarshal(line, &env); err != nil || env.Scanner == "" {
					continue
				}
				if pc.Scanner != nil {
					pc.Scanner(env.Scanner, env.Version)
				}
				continue
			}

			var rf domain.RawFinding
			if err := json.Unmarshal(line, &rf); err != nil {
				if !reportErr(fmt.Sprintf("wasm.stdout:line %d", lineNum), "invalid json finding emitted by parser") {
					return
				}
				continue
			}

			if rf.RuleID == "" && rf.Title == "" {
				if !reportErr(fmt.Sprintf("wasm.stdout:line %d", lineNum), "finding missing both rule_id and title") {
					return
				}
				continue
			}

			// Ensure required default fields if omitted by wasm module
			// The line is the finding as the module wrote it, secret_value included: never the raw payload of a secret finding (D42).
			// The ingest redacts every payload again before it is stored (internal/ingest/redact.go).
			if len(rf.RawPayload) == 0 && rf.Category != domain.CategorySecret && rf.SecretValue == "" {
				rf.RawPayload = bytes.Clone(line)
			}
			if rf.Title == "" {
				rf.Title = rf.RuleID
			}
			if rf.RuleID == "" {
				rf.RuleID = rf.Title
			}
			if rf.Category == "" {
				rf.Category = domain.FindingCategory(p.spec.Category)
			}
			if rf.Category == "" {
				rf.Category = domain.CategorySAST
			}
			if rf.ScannerFamily == "" {
				rf.ScannerFamily = p.spec.Family
			}
			if rf.Severity == "" {
				rf.Severity = domain.SeverityMedium
			}

			foundCount++
			if !yield(rf, nil) {
				return
			}
		}

		if err := scanner.Err(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			yield(domain.RawFinding{}, fmt.Errorf("wasm stdout read error: %w", err))
			return
		}

		// Check module exit status
		<-ended // it closed the pipe, so it is over
		if err := clock.over(); err != nil {
			yield(domain.RawFinding{}, fmt.Errorf("%w: %w", ErrWasmExecution, err))
			return
		}
		if modErr != nil {
			// Ignore normal exit code 0
			if !strings.Contains(modErr.Error(), "exit_code(0)") {
				rawErr := modErr.Error()
				errMsg := "wasm module exited with an error"
				if strings.Contains(rawErr, "memory limit") {
					errMsg = fmt.Sprintf("memory limit of %d MB exceeded", limits.memoryMB)
				}
				slog.Warn("wasm parser exited with error", "parser", p.spec.Name, "error", rawErr, "stderr", stderrBuf.String())
				yield(domain.RawFinding{}, fmt.Errorf("%w: %s", ErrWasmExecution, errMsg))
			}
		}
	}
}
