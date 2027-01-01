package wasm_test

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
	"rampart/internal/integrations"
	"rampart/internal/integrations/wasm"
)

// guest is a module that is made here, byte by byte, so that a test needs no compiler: it writes text to fd so many times, and then ends
// or works for ever. An answer to a write is not looked at, as in a careless parser.
type guest struct {
	fd    byte // 1 stdout, 2 stderr
	text  string
	times int // 0: none; -1: without end
	spin  bool
	pages int // of memory, 64 KiB each
}

func (g guest) code() []byte {
	leb := func(n int) (out []byte) { // unsigned
		for {
			b := byte(n & 0x7f)
			if n >>= 7; n == 0 {
				return append(out, b)
			}
			out = append(out, b|0x80)
		}
	}
	sleb := func(n int) (out []byte) { // signed, for i32.const
		for {
			b := byte(n & 0x7f)
			n >>= 7
			if n == 0 && b&0x40 == 0 || n == -1 && b&0x40 != 0 {
				return append(out, b)
			}
			out = append(out, b|0x80)
		}
	}
	name := func(s string) []byte { return append(leb(len(s)), s...) }
	section := func(id byte, parts ...[]byte) []byte {
		var body []byte
		for _, p := range parts {
			body = append(body, p...)
		}
		return append(append([]byte{id}, leb(len(body))...), body...)
	}
	const i32 = 0x7f
	fn := []byte{1, 1, i32, 0x41} // one local; i32.const
	fn = append(append(fn, sleb(g.times)...), 0x21, 0)
	if g.times != 0 {
		fn = append(fn, 0x03, 0x40, 0x41, g.fd, 0x41, 0, 0x41, 1, 0x41, 8, 0x10, 0, 0x1a) // loop: fd_write(fd, 0, 1, 8), drop
		if g.times > 0 {
			fn = append(fn, 0x20, 0, 0x41, 1, 0x6b, 0x22, 0, 0x0d, 0) // once less, and again unless it is 0
		} else {
			fn = append(fn, 0x0c, 0)
		}
		fn = append(fn, 0x0b)
	}
	if g.spin {
		fn = append(fn, 0x03, 0x40, 0x0c, 0, 0x0b)
	}
	fn = append(fn, 0x0b)
	n := len(g.text)
	data := append([]byte{16, 0, 0, 0, byte(n), byte(n >> 8), byte(n >> 16), 0, 0, 0, 0, 0, 0, 0, 0, 0}, g.text...)

	out := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	out = append(out, section(1, []byte{2, 0x60, 4, i32, i32, i32, i32, 1, i32, 0x60, 0, 0})...)
	out = append(out, section(2, []byte{1}, name("wasi_snapshot_preview1"), name("fd_write"), []byte{0, 0})...)
	out = append(out, section(3, []byte{1, 1})...)
	out = append(out, section(5, []byte{1, 0}, leb(max(g.pages, 2)))...)
	out = append(out, section(7, []byte{2}, name("memory"), []byte{2, 0}, name("_start"), []byte{0, 1})...)
	out = append(out, section(10, []byte{1}, leb(len(fn)), fn)...)
	return append(out, section(11, []byte{1, 0, 0x41, 0, 0x0b}, leb(len(data)), data)...)
}

func (g guest) parser(t *testing.T, limits string) *wasm.WasmParser {
	t.Helper()
	p, err := wasm.NewWasmParserFromSpec("test", []byte("spec:\n  name: test\n  family: test\n  category: sast\n  source: {oci: local/test}\n  limits: "+limits+"\n"), g.code())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const oneFinding = `{"rule_id":"R-1","title":"a finding"}` + "\n"

// read reads all that a parser gives, and fails when it does not come to an end, or leaves something that still works behind.
func read(t *testing.T, ctx context.Context, p *wasm.WasmParser, each func(int) bool) (n int, last error) {
	t.Helper()
	before := runtime.NumGoroutine()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, err := range p.Parse(ctx, strings.NewReader("{}"), domain.ParseContext{}) {
			if last = err; err != nil {
				continue
			}
			if n++; each != nil && !each(n) {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the parser is never stopped")
	}
	for range 100 {
		if runtime.NumGoroutine() <= before {
			return n, last
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%d goroutines before, %d after: the module still works", before, runtime.NumGoroutine())
	return n, last
}

func TestLimits_AParserThatEnds(t *testing.T) {
	n, err := read(t, t.Context(), guest{fd: 1, text: oneFinding, times: 3}.parser(t, "{maxMemoryMB: 16, timeoutSeconds: 20}"), nil)
	if n != 3 || err != nil {
		t.Errorf("%d findings, %v", n, err)
	}
}

// A parser that writes without end is stopped where it writes, at full speed.
func TestLimits_AParserThatWritesWithoutEnd(t *testing.T) {
	for name, g := range map[string]guest{"to stderr": {fd: 2, text: "x", times: -1}, "to stdout": {fd: 1, text: "\n", times: -1}} {
		start := time.Now()
		_, err := read(t, t.Context(), g.parser(t, "{timeoutSeconds: 1}"), nil)
		if !errors.Is(err, wasm.ErrWasmExecution) || !strings.Contains(err.Error(), "longer than 1s (limits.timeoutSeconds)") {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d < 900*time.Millisecond || d > 10*time.Second {
			t.Errorf("%s: stopped after %s", name, d)
		}
	}
}

// One that hangs in a loop of its own calls nobody. It is stopped when it is read carefully. (Read at full speed it could not be, and it
// would hold this whole process: that is what the careful reading is for.)
func TestLimits_AParserThatHangs(t *testing.T) {
	for name, c := range map[string]struct {
		guest        guest
		limits, says string
		job          time.Duration
	}{
		"at once":                  {guest{spin: true}, "{}", "did not end in the time of the job", time.Second},
		"after two findings":       {guest{fd: 1, text: oneFinding, times: 2, spin: true}, "{}", "did not end in the time of the job", time.Second},
		"with a limit, five times": {guest{spin: true}, "{timeoutSeconds: 1}", "longer than 5s", time.Minute},
	} {
		ctx, cancel := context.WithTimeout(integrations.Careful(t.Context()), c.job)
		n, err := read(t, ctx, c.guest.parser(t, c.limits), nil)
		cancel()
		if !errors.Is(err, wasm.ErrWasmExecution) || !strings.Contains(err.Error(), c.says) || n != c.guest.times {
			t.Errorf("%s: %d findings, %v", name, n, err)
		}
	}
	// A parser that works is read in the same way.
	if n, err := read(t, integrations.Careful(t.Context()), guest{fd: 1, text: oneFinding, times: 3}.parser(t, "{}"), nil); n != 3 || err != nil {
		t.Errorf("one that works: %d findings, %v", n, err)
	}
}

// What the server needs to save a finding is not the parser's time.
func TestLimits_TheTimeOfTheServerDoesNotCount(t *testing.T) {
	n, err := read(t, t.Context(), guest{fd: 1, text: oneFinding, times: 3}.parser(t, "{timeoutSeconds: 1}"), func(n int) bool {
		if n < 3 {
			time.Sleep(1200 * time.Millisecond)
		}
		return true
	})
	if n != 3 || err != nil {
		t.Errorf("%d findings, %v", n, err)
	}
}

// The server stops, or the reader has enough: the module does not work on.
func TestLimits_StoppedFromOutside(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	n, err := read(t, ctx, guest{fd: 1, text: oneFinding, times: -1}.parser(t, "{}"), func(int) bool { cancel(); return true })
	if n < 1 || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "timeoutSeconds") {
		t.Errorf("cancelled: %d findings, %v", n, err)
	}
	if n, err := read(t, t.Context(), guest{fd: 1, text: oneFinding, times: -1}.parser(t, "{}"), func(n int) bool { return n < 5 }); n != 5 || err != nil {
		t.Errorf("a reader that has enough: %d findings, %v", n, err)
	}
	if _, err := read(t, t.Context(), guest{fd: 1, text: strings.Repeat("x", 60_000), times: -1}.parser(t, "{}"), nil); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("a line without end: %v", err)
	}
}

func TestLimits_Memory(t *testing.T) {
	const mb = 16 // pages
	for _, c := range []struct {
		limits string
		pages  int
		ok     bool
	}{
		{"{maxMemoryMB: 32}", 32 * mb, true}, {"{maxMemoryMB: 32}", 32*mb + 1, false},
		{"{}", 64 * mb, true}, {"{}", 1024*mb + 1, false}, {"{maxMemoryMB: -5}", 1024*mb + 1, false},
		{"{maxMemoryMB: 1000000}", 2, true}, // more than there can be: it is not a reason to crash
	} {
		_, err := read(t, t.Context(), guest{pages: c.pages}.parser(t, c.limits), nil)
		if (err == nil) != c.ok {
			t.Errorf("%s with %d pages: %v", c.limits, c.pages, err)
		}
	}
}

// A module that ends badly is told with the end of what it said, however much that was.
func TestLimits_WhatItSaid(t *testing.T) {
	code := guest{fd: 2, text: strings.Repeat("n", 5000), times: 100}.code()
	p, err := wasm.NewWasmParserFromSpec("test", []byte("spec: {name: test, source: {oci: x}}"), trapped(code))
	if err != nil {
		t.Fatal(err)
	}
	_, err = read(t, t.Context(), p, nil)
	if err == nil || !strings.Contains(err.Error(), "wasm module exited with an error") || strings.Contains(err.Error(), "nnn") {
		t.Errorf("%.200v", err)
	}
}

// trapped makes the function fail after its first write: "unreachable" takes the place of the drop.
func trapped(code []byte) []byte {
	i := strings.Index(string(code), string([]byte{0x10, 0, 0x1a}))
	if i < 0 {
		panic("the module writes nothing")
	}
	out := append([]byte(nil), code...)
	out[i+2] = 0x00
	return out
}

// A module says why it could not read a record with a code. Its own words may quote the report and are not shown.
func TestParser_WhyARecordWasNotRead(t *testing.T) {
	for code, want := range map[string]string{
		`"code":"missing_field",`: "the record lacks a field it must have",
		`"code":"unsupported",`:   "the record is of a kind or version this parser does not read",
		`"code":"s3cr3t",`:        "unreadable record reported by parser",
		``:                        "unreadable record reported by parser",
	} {
		var got []domain.RecordError
		p := guest{fd: 1, text: `{"__record_error":{` + code + `"where":"record 3","message":"s3cr3t"}}` + "\n", times: 1}.parser(t, "{}")
		for _, err := range p.Parse(t.Context(), strings.NewReader("{}"), domain.ParseContext{RecordError: func(e domain.RecordError) { got = append(got, e) }}) {
			t.Errorf("%s: %v", code, err)
		}
		if len(got) != 1 || got[0].Message != want || got[0].Where != "record 3" {
			t.Errorf("%s: %+v", code, got)
		}
	}
}

// The same holds for where the record is: a place is shown, and anything that could be a piece of the report is not.
func TestParser_WhereARecordWasNotRead(t *testing.T) {
	for where, shown := range map[string]bool{
		"record 3":                         true,
		"$.results[3].rule_id":             true,
		"web/src/app.ts":                   true,
		"VulnerabilityReport shop/api-1":   true,
		"":                                 false,
		"password=hunter2":                 false,
		"postgres://u:p@db/x":              false,
		"the key is s3cr3t":                false,
		`say \"s3cr3t\"`:                   false,
		`a\nb`:                             false,
		`\u001b[2Jx`:                       false,
		strings.Repeat("a", 129):           false,
		"Kind " + strings.Repeat("a", 124): false,
	} {
		var got []domain.RecordError
		p := guest{fd: 1, text: `{"__record_error":{"where":"` + where + `"}}` + "\n", times: 1}.parser(t, "{}")
		for _, err := range p.Parse(t.Context(), strings.NewReader("{}"), domain.ParseContext{RecordError: func(e domain.RecordError) { got = append(got, e) }}) {
			t.Errorf("%s: %v", where, err)
		}
		want := "wasm.stdout:line 1"
		if shown {
			want = where
		}
		if len(got) != 1 || got[0].Where != want {
			t.Errorf("%q: %+v", where, got)
		}
	}
}
