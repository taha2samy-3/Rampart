package lua

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
)

func run(t *testing.T, limits, body string, onFinding func()) (int, error) {
	t.Helper()
	p, err := NewLuaParserFromSpec("limited", []byte("spec:\n  family: x\n  category: sast\n"+limits+"  script: |\n    function parse(input, emit)\n      "+strings.ReplaceAll(body, "\n", "\n      ")+"\n    end\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n := 0
	for _, err := range p.Parse(ctx, strings.NewReader("the report"), domain.ParseContext{}) {
		if err != nil {
			return n, err
		}
		n++
		if onFinding != nil {
			onFinding()
		}
	}
	return n, nil
}

func TestScriptIsStoppedAfterItsTime(t *testing.T) {
	const limits = "  limits: {timeoutSeconds: 1}\n"
	for name, body := range map[string]string{
		"a loop":                         "emit({title = 'one'})\nwhile true do end",
		"a loop that catches its errors": "emit({title = 'one'})\nwhile true do pcall(function() while true do end end) end",
	} {
		start := time.Now()
		n, err := run(t, limits, body, nil)
		if !errors.Is(err, errTime) || !errors.Is(err, ErrExecution) || n != 1 {
			t.Errorf("%s: %d findings, %v", name, n, err)
		}
		if d := time.Since(start); d < 900*time.Millisecond || d > 10*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
}

// Saving a finding can wait for the database. That is not the script's time.
func TestSavingDoesNotCountAsTheScriptsTime(t *testing.T) {
	n, err := run(t, "  limits: {timeoutSeconds: 1}\n", "for i = 1, 2 do emit({title = tostring(i)}) end", func() { time.Sleep(1200 * time.Millisecond) })
	if err != nil || n != 2 {
		t.Errorf("%d findings, %v", n, err)
	}
}

// The time adds up over the findings: a script that never works long between two of them is stopped as well.
func TestTheScriptsTimeAddsUp(t *testing.T) {
	now := time.Now()
	w := &watch{left: time.Minute, since: now.Add(-40 * time.Second)}
	if w.overTime(now) {
		t.Fatal("40 of 60 seconds is not over")
	}
	w.pause()
	if w.overTime(now.Add(time.Hour)) {
		t.Fatal("the clock runs while a finding is saved")
	}
	w.resume()
	if at := time.Now(); w.overTime(at.Add(15*time.Second)) || !w.overTime(at.Add(25*time.Second)) {
		t.Fatalf("20 seconds are left, not %s", w.left)
	}
}

func TestScriptIsStoppedAtItsMemory(t *testing.T) {
	const limits = "  limits: {maxMemoryMB: 64}\n"
	for name, body := range map[string]string{
		"a table that grows":  "local t = {}\nfor i = 1, 1e9 do t[i] = 'row ' .. i end",
		"texts that are kept": "local t = {}\nfor i = 1, 1e6 do t[i] = string.rep('x', 1048576) .. i end",
	} {
		if _, err := run(t, limits, body, nil); !errors.Is(err, errMemory) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What is thrown away again is not held against it.
	if n, err := run(t, limits, "for i = 1, 400 do local s = string.rep('x', 1048576) .. i end\nemit({title = 'done'})", nil); err != nil || n != 1 {
		t.Errorf("garbage: %d findings, %v", n, err)
	}
}

func TestRepeatIsBounded(t *testing.T) {
	for call, want := range map[string]string{
		"string.rep('ab', 3)": "ababab", "('x'):rep(2)": "xx", "string.rep('x', 0)": "", "string.rep('x', -1)": "", "string.rep('', 1e9)": "",
		"#string.rep('x', 16777216)": "16777216",
	} {
		if _, err := run(t, "", fmt.Sprintf("local got = tostring(%s)\nif got ~= %q then error('got ' .. got) end", call, want), nil); err != nil {
			t.Errorf("%s: %v", call, err)
		}
	}
	for _, call := range []string{"string.rep('x', 16777217)", "('ab'):rep(1e10)"} {
		script := fmt.Sprintf("local ok, err = pcall(function() return %s end)\nif ok then error('expected limit error') end\nif not tostring(err):find('longer than 16 MiB', 1, true) then error('unexpected error: ' .. tostring(err)) end", call)
		if _, err := run(t, "", script, nil); err != nil {
			t.Errorf("%s: %v", call, err)
		}
		if _, err := run(t, "", "local s = "+call, nil); err == nil || !strings.Contains(err.Error(), "script execution failed") {
			t.Errorf("%s sanitized outer error: %v", call, err)
		}
	}
}

func TestACancelledJobIsNotTheScriptsFault(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := stopped(ctx, errors.New("x"))
	if !errors.Is(err, context.Canceled) || errors.Is(err, errTime) || errors.Is(err, errMemory) {
		t.Errorf("%v", err)
	}
}

func TestHeapCeiling(t *testing.T) {
	const mb = 1 << 20
	for _, tc := range []struct {
		now   uint64
		max   int
		limit uint64
		want  uint64
	}{
		{100 * mb, 64, 1000 * mb, 164 * mb}, // the parser's own limit
		{100 * mb, 0, 1000 * mb, 800 * mb},  // the server's
		{100 * mb, 0, 0, 0},                 // neither is known: none
	} {
		if got := heapCeiling(tc.now, tc.max, tc.limit); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
		}
	}
}
