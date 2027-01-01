package collector

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/schedule"
)

const (
	// lookTimeout ends a look that hangs; what it did not reach is read by the next.
	lookTimeout = 20 * time.Minute
	// retryAfter is how soon a source is looked at again when something waits.
	retryAfter = time.Minute
)

// SourceLister gives the ClusterScanSources.
type SourceLister interface {
	ListClusterScanSources(ctx context.Context) ([]domain.StoredPolicyObject, error)
}

// Round looks at every source that is due, and keeps how it went.
func (c *Collector) Round(ctx context.Context, sources SourceLister) {
	objs, err := sources.ListClusterScanSources(ctx)
	if err != nil {
		c.Log.Warn("cluster reports: listing the sources failed", "err", err)
		schedule.Fail(ctx, err)
		return
	}
	statuses, err := c.Store.ListClusterScanSourceStatus(ctx)
	if err != nil {
		c.Log.Warn("cluster reports: reading the status of the sources failed", "err", err)
		schedule.Fail(ctx, err)
		return
	}
	last := map[string]*domain.ClusterScanSourceStatus{}
	for i := range statuses {
		last[statuses[i].Name] = &statuses[i]
	}
	for _, o := range objs {
		prev := last[o.Name]
		delete(last, o.Name)
		if !o.InForce || ctx.Err() != nil { // a changed spec that is wrong leaves the one before in force
			continue
		}
		sp, err := domain.ParseClusterScanSourceSpec(o.Spec)
		if err != nil || !c.due(sp, prev) {
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, lookTimeout)
		st := c.Look(lctx, o.Name, sp, prev)
		cancel()
		if err := c.Store.SaveClusterScanSourceStatus(ctx, st); err != nil {
			c.Log.Warn("cluster reports: keeping the status failed", "source", o.Name, "err", err)
			schedule.Fail(ctx, err)
		}
	}
	for name := range last { // its resource was deleted; what it found stays
		if err := c.Store.DeleteClusterScanSourceStatus(ctx, name); err != nil {
			c.Log.Warn("cluster reports: forgetting a deleted source failed", "source", name, "err", err)
			schedule.Fail(ctx, err)
		}
	}
}

func (c *Collector) due(sp domain.ClusterScanSourceSpec, last *domain.ClusterScanSourceStatus) bool {
	if last == nil || last.SpecHash != SpecHash(sp) {
		return true
	}
	after := sp.Every()
	if !sp.Suspend && last.Reason != "" {
		after = min(after, retryAfter)
	}
	for _, r := range last.Resources {
		if r.Waiting > 0 || r.Reason != "" {
			after = min(after, retryAfter)
		}
	}
	return c.Now().Sub(last.CheckedAt) >= after
}

// Run runs a Round every interval while ctx lives, on one replica at a time.
func (c *Collector) Run(ctx context.Context, sources SourceLister, pool *pgxpool.Pool, interval time.Duration) {
	t := schedule.Task{ID: schedule.ClusterReports, Lock: 0x52414d50_434c5354, Every: interval, Pool: pool, Log: c.Log} // "RAMPCLST"
	t.Loop(ctx, func(ctx context.Context) { c.Round(ctx, sources) })
}
