package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"rampart/internal/domain"
)

// maxStep is the most one feed may take, however well it moves: a mirror that sends a byte a minute must not hold the
// round for ever.
const maxStep = 4 * time.Hour

// progressEvery is how often the progress of a feed is written for the page.
const progressEvery = 3 * time.Second

// errStalled is why a step was stopped: nothing was read or written for its limit.
var errStalled = errors.New("the sync stopped moving")

type stepKey struct{}

// step is one feed's work. Its limit is counted from the last time it moved, not from its start: the first read of a
// large archive on a small database is slow and not stuck, and cutting it off would only make the next round begin
// again (D257).
type step struct {
	timer  *time.Timer
	limit  time.Duration
	report func(domain.FeedProgress)

	mu       sync.Mutex
	progress domain.FeedProgress
	reported time.Time
}

// step is the context of one feed's work. moved(ctx) says that it moves.
func (s *FeedSyncer) step(ctx context.Context, cfg FeedConfig, feed string) (context.Context, context.CancelFunc) {
	ctx, end := context.WithTimeout(ctx, max(maxStep, cfg.StepTimeout))
	ctx, stop := context.WithCancelCause(ctx)
	st := &step{limit: cfg.StepTimeout, report: func(p domain.FeedProgress) { s.saveProgress(ctx, feed, p) }}
	st.timer = time.AfterFunc(cfg.StepTimeout, func() {
		stop(fmt.Errorf("%w: nothing was read or written for %s", errStalled, cfg.StepTimeout))
	})
	return context.WithValue(ctx, stepKey{}, st), func() { st.timer.Stop(); stop(nil); end() }
}

// moved gives the step of ctx its whole limit again. change, when it is not nil, says how far it is.
func moved(ctx context.Context, change func(*domain.FeedProgress)) {
	st, _ := ctx.Value(stepKey{}).(*step)
	if st == nil || ctx.Err() != nil {
		return
	}
	st.timer.Reset(st.limit)
	if change == nil {
		return
	}
	st.mu.Lock()
	part := st.progress.Part
	change(&st.progress)
	p, due := st.progress, st.progress.Part != part || time.Since(st.reported) >= progressEvery
	if due {
		st.reported = time.Now()
	}
	st.mu.Unlock()
	if due {
		st.report(p)
	}
}

// stepError is err, with the reason when the step was stopped because it no longer moved ("context canceled" says nothing).
func stepError(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); err != nil && errors.Is(cause, errStalled) {
		return fmt.Errorf("%w (%w)", cause, err)
	}
	return err
}

// saveProgress is for the page only: a write that fails costs nothing but a number that is late.
func (s *FeedSyncer) saveProgress(ctx context.Context, feed string, p domain.FeedProgress) {
	b, err := json.Marshal(p)
	if err != nil {
		return
	}
	_, _ = s.pool.Exec(ctx, `UPDATE feed_state SET progress = $2::jsonb WHERE feed = $1 AND status = 'syncing'`, feed, string(b))
}

// movingReader says that the step moves each time something is read.
type movingReader struct {
	ctx context.Context
	r   io.Reader
}

func (m movingReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		moved(m.ctx, nil)
	}
	return n, err
}
