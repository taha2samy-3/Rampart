package wasm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// A parser is stopped where it calls the server: when it reads, writes or asks for the time. A loop that does none of that can only be
// stopped when the runtime looks at every turn of every loop, and that makes a parser five times slower (measured: 855 KB of SARIF in 1.1
// or 5.3 seconds). So a report is read at full speed, and one whose reading ended with the server is read again with that check (D285).
const (
	// defaultMemoryMB is the memory of a parser without limits.maxMemoryMB, as for the readers of SBOMs.
	defaultMemoryMB = 1024
	maxMemoryMB     = 4095 // a 32-bit module cannot address more, and the runtime panics when it is asked for more
	stderrTail      = 2048
	// carefulTimes is how much longer a parser may take while every loop is looked at.
	carefulTimes = 5
)

type limits struct {
	memoryMB int
	time     time.Duration // 0: that of the job
}

func limitsOf(memoryMB, seconds int, careful bool) limits {
	l := limits{memoryMB: min(memoryMB, maxMemoryMB), time: time.Duration(max(seconds, 0)) * time.Second}
	if memoryMB <= 0 {
		l.memoryMB = defaultMemoryMB
	}
	if careful {
		l.time *= carefulTimes
	}
	return l
}

// clock cancels a context when a parser has worked for longer than it may. What the server needs to save a finding does not count.
type clock struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	left   time.Duration
	timer  *time.Timer // nil: no limit
	ticks  int64
}

// errTime is the cause of a context that a clock cancelled.
type errTime time.Duration

func (e errTime) Error() string {
	return fmt.Sprintf("the parser worked for longer than %s (limits.timeoutSeconds)", time.Duration(e))
}

func startClock(ctx context.Context, limit time.Duration) (context.Context, *clock) {
	ctx, cancel := context.WithCancelCause(ctx)
	c := &clock{ctx: ctx, cancel: cancel, left: limit}
	if limit > 0 {
		c.timer = time.AfterFunc(limit, func() { cancel(errTime(limit)) })
		c.timer.Stop()
	}
	return ctx, c
}

// waits counts the time of one call.
func (c *clock) waits(f func() bool) bool {
	if c.timer == nil {
		return f()
	}
	since := time.Now()
	c.timer.Reset(max(c.left, 0))
	ok := f()
	c.timer.Stop()
	c.left -= time.Since(since)
	return ok
}

// over says why the parser was stopped from outside; nil when it was not.
func (c *clock) over() error {
	err := context.Cause(c.ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("the parser did not end in the time of the job: %w", err)
	}
	return err
}

func (c *clock) stop() { c.cancel(nil) }

// check ends the module that called the server, when it may not go on. The runtime makes an error of the panic.
func (c *clock) check() {
	if err := context.Cause(c.ctx); err != nil {
		panic(err)
	}
}

// nanotime is the runtime's own clock for a module, which counts its questions and tells nothing about the server.
func (c *clock) nanotime() int64 {
	c.check()
	c.ticks += int64(time.Millisecond)
	return c.ticks
}

// guarded is a stream of a module that ends the module when it may not go on. An error alone would not: a module can ignore it.
type guarded struct {
	c *clock
	r io.Reader
	w io.Writer
}

func (g guarded) Read(p []byte) (int, error) {
	g.c.check()
	return g.r.Read(p)
}

func (g guarded) Write(p []byte) (int, error) {
	g.c.check()
	return g.w.Write(p)
}

// tail keeps the end of what a module writes to its stderr, so that one that writes without end does not fill the memory of the server.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.b = append(t.b, p...); len(t.b) > stderrTail {
		t.b = append([]byte(nil), t.b[len(t.b)-stderrTail:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}
