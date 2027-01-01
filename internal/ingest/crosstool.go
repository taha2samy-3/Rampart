package ingest

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"rampart/internal/crosstool"
	"rampart/internal/domain"
	"rampart/internal/workflow"
)

// holdCrossTool gives the DedupPolicy of a tenant (D237), and holds what the tools report about the asset and track when it makes one issue of
// it. Nil: there is nothing to do. It is called before any finding is locked.
func holdCrossTool(ctx context.Context, st Store, scope CloseScope, ephemeral bool) (*crosstool.CrossTool, error) {
	ct, ok := st.(workflow.CrossToolStore)
	if !ok || ephemeral {
		return nil, nil
	}
	p, _, err := workflow.CrossToolPolicy(ctx, ct, scope.TenantID)
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	if !p.Enabled { // what is left of a policy that was switched off is given back by the sweep
		return nil, nil
	}
	if err := ct.LockTrack(ctx, scope.TenantID, scope.AssetID, scope.Track); err != nil {
		return nil, fmt.Errorf("ingest: holding what the tools report about an asset: %w", err)
	}
	return &p, nil
}

// settleCrossTool makes one finding stand for each group that has one of of. known are changed with what is stored. It returns the keys
// of the known findings that are put aside.
func (e *Engine) settleCrossTool(ctx context.Context, st Store, tenantID uuid.UUID, p *crosstool.CrossTool, of, known []*domain.Finding) (map[string]bool, error) {
	if p == nil {
		return nil, nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, f := range of {
		if f.CorrelationKey != "" && p.Covers(f.Category) && !seen[f.CorrelationKey] {
			seen[f.CorrelationKey] = true
			keys = append(keys, f.CorrelationKey)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	svc := workflow.New(st)
	if e.scorer != nil {
		svc.SetScorer(e.scorer)
	}
	if err := svc.Settle(ctx, st.(workflow.CrossToolStore), tenantID, *p, keys, known); err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	aside := map[string]bool{}
	for _, f := range known {
		if f.PutAside() {
			aside[f.FindingKey] = true
		}
	}
	return aside, nil
}
