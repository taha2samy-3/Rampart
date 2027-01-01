package lua

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// A Lua script runs inside the server, not in a memory of its own as a WASM module does, and the interpreter has no limits. A script
// with a mistake in it could take the memory of the server, or run until the job is cancelled after half an hour (docs/16 D278).
const (
	// defaultScriptTime is how long a script may work when limits.timeoutSeconds is not set. Saving what it found does not count.
	defaultScriptTime = 5 * time.Minute
	// maxRepeat is the longest text string.rep makes. The interpreter cannot be stopped inside one call, so this one is refused before.
	maxRepeat = 16 << 20
	// memoryShare is how much of the server's memory may be in use while a script without limits.maxMemoryMB runs.
	memoryShare = 0.8
	watchEvery  = 25 * time.Millisecond
)

var (
	errTime   = errors.New("the script took longer than it may")
	errMemory = errors.New("the script needs more memory than it may take")
)

// watch stops a script that takes too long or too much memory, by cancelling the context the interpreter looks at before each step.
type watch struct {
	cancel context.CancelCauseFunc
	stop   chan struct{}
	done   sync.WaitGroup

	mu      sync.Mutex
	left    time.Duration
	since   time.Time // of the script working; zero while the server saves what it found
	ceiling uint64    // of the heap, in bytes; 0: none
}

func startWatch(ctx context.Context, limit time.Duration, maxMemoryMB int) (context.Context, *watch) {
	if limit <= 0 {
		limit = defaultScriptTime
	}
	ctx, cancel := context.WithCancelCause(ctx)
	w := &watch{cancel: cancel, stop: make(chan struct{}), left: limit, since: time.Now(), ceiling: heapCeiling(heapInUse(), maxMemoryMB, memoryLimit())}
	w.done.Add(1)
	go w.run()
	return ctx, w
}

func (w *watch) run() {
	defer w.done.Done()
	tick := time.NewTicker(watchEvery)
	defer tick.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-tick.C:
		}
		if w.overTime(time.Now()) {
			w.cancel(errTime)
			return
		}
		if w.ceiling == 0 || heapInUse() <= w.ceiling {
			continue
		}
		runtime.GC() // what is over the ceiling may be garbage
		if heapInUse() > w.ceiling {
			w.cancel(errMemory)
			return
		}
	}
}

func (w *watch) overTime(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.since.IsZero() && now.Sub(w.since) > w.left
}

// pause stops the clock while the server works on a finding.
func (w *watch) pause() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.left -= time.Since(w.since)
	w.since = time.Time{}
}

func (w *watch) resume() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.since = time.Now()
}

func (w *watch) close() {
	close(w.stop)
	w.done.Wait()
	w.cancel(nil)
}

// heapCeiling is how large the heap may get. A limit of the parser is what may be added to it while the script runs; other work of the
// server at that moment counts too, because Go cannot tell whose memory it is. Without one the script is stopped when the server as a
// whole comes close to its own limit, where the alternative is that the kernel stops the server and every job in it.
func heapCeiling(now uint64, maxMemoryMB int, limit uint64) uint64 {
	if maxMemoryMB > 0 {
		return now + uint64(maxMemoryMB)<<20
	}
	return uint64(float64(limit) * memoryShare)
}

func heapInUse() uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return s[0].Value.Uint64()
}

// memoryLimit is the memory the server may use: GOMEMLIMIT or the limit of its container, whichever is lower. 0: neither is set.
func memoryLimit() uint64 {
	limit := uint64(math.MaxInt64)
	if n := debug.SetMemoryLimit(-1); n > 0 {
		limit = uint64(n)
	}
	if b, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && n < limit { // "max": no limit
			limit = n
		}
	}
	if limit == math.MaxInt64 {
		return 0
	}
	return limit
}

// boundRepeat replaces string.rep with one that refuses a result longer than maxRepeat.
func boundRepeat(L *lua.LState) {
	lib, ok := L.GetGlobal(lua.StringLibName).(*lua.LTable)
	if !ok {
		return
	}
	lib.RawSetString("rep", L.NewFunction(func(L *lua.LState) int {
		s, n := L.CheckString(1), L.CheckInt(2)
		if n <= 0 || s == "" {
			L.Push(lua.LString(""))
			return 1
		}
		if n > maxRepeat/len(s) {
			L.RaiseError("string.rep: the result would be longer than %d MiB", maxRepeat>>20)
			return 0
		}
		L.Push(lua.LString(strings.Repeat(s, n)))
		return 1
	}))
}

// stopped says why the script was stopped without exposing raw interpreter errors or report content (H36).
func stopped(ctx context.Context, err error) error {
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errTime), errors.Is(cause, errMemory):
		return fmt.Errorf("%w: %w", ErrExecution, cause)
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", ErrExecution, ctx.Err())
	}
	slog.Warn("lua parser execution failed", "error", err)
	return fmt.Errorf("%w: script execution failed", ErrExecution)
}
