package collector

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
)

const (
	// lookTimeout ends a look that hangs; what it did not reach is read by the next.
	lookTimeout = 20 * time.Minute
	// retryAfter is how soon a source is looked at again when something waits.
	retryAfter = time.Minute
)

// SourceLister gives the ClusterScanSources.
type SourceLister interface {
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
}

// Round looks at every source that is due, and keeps how it went.
func (c *Collector) Round(ctx context.Context, sources SourceLister) {
	objs, err := sources.ListPoliciesByKind(ctx, uuid.Nil, domain.ClusterScanSourceKind)
	if err != nil {
		c.Log.Warn("cluster reports: listing the sources failed", "err", err)
		return
	}
	statuses, err := c.Store.ListClusterScanSourceStatus(ctx)
	if err != nil {
		c.Log.Warn("cluster reports: reading the status of the sources failed", "err", err)
		return
	}
	last := map[string]*domain.ClusterScanSourceStatus{}
	for i := range statuses {
		last[statuses[i].Name] = &statuses[i]
	}
	for _, o := range objs {
		if o.Origin != "cluster" {
			continue
		}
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
		}
	}
	for name := range last { // its resource was deleted; what it found stays
		if err := c.Store.DeleteClusterScanSourceStatus(ctx, name); err != nil {
			c.Log.Warn("cluster reports: forgetting a deleted source failed", "source", name, "err", err)
		}
	}
}

func (c *Collector) due(sp domain.ClusterScanSourceSpec, last *domain.ClusterScanSourceStatus) bool {
	if last == nil || last.SpecHash != SpecHash(sp) {
		return true
	}
	after := sp.Every()
	for _, r := range last.Resources {
		if r.Waiting > 0 {
			after = min(after, retryAfter)
		}
	}
	return c.Now().Sub(last.CheckedAt) >= after
}

// Run runs a Round every interval while ctx lives, on one replica at a time.
func (c *Collector) Run(ctx context.Context, sources SourceLister, pool *pgxpool.Pool, interval time.Duration) {
	const lockKey = int64(0x52414d50_434c5354) // "RAMPCLST"
	round := func() {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			return
		}
		defer conn.Release()
		var got bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, lockKey).Scan(&got); err != nil || !got {
			return
		}
		defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockKey) }()
		c.Round(ctx, sources)
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		round()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
