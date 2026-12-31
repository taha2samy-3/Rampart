package wasm

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The times of all calls count together: a parser that needs a little for each finding is stopped too.
func TestLimits_TheClockAddsUp(t *testing.T) {
	ctx, c := startClock(t.Context(), 300*time.Millisecond)
	defer c.stop()
	work := func() bool {
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
		return true
	}
	if c.waits(work); c.over() != nil {
		t.Fatalf("stopped after the first call: %v", c.over())
	}
	c.waits(work)
	var late errTime
	if !errors.As(c.over(), &late) {
		t.Errorf("400 ms of 300: %v", c.over())
	}
	// One that was stopped by somebody else is not told that it was slow.
	outer, cancel := context.WithCancel(t.Context())
	_, c = startClock(outer, time.Hour)
	defer c.stop()
	cancel()
	if err := c.over(); !errors.Is(err, context.Canceled) || errors.As(err, &late) {
		t.Errorf("cancelled from outside: %v", err)
	}
}
