package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"rampart/internal/collector"
	"rampart/internal/domain"
	"rampart/internal/jobs"
	"rampart/internal/store"
)

// ReportIngestFormatNotAccepted is a parser that the ingestion policy of the source does not list.
const ReportIngestFormatNotAccepted = "FormatNotAccepted"

// ClusterReports is the pipeline behind the collector (D236): a report read in a cluster becomes the run an upload would.
type ClusterReports struct{ g *Gateway }

// ClusterReports gives it.
func (g *Gateway) ClusterReports() ClusterReports { return ClusterReports{g} }

var _ collector.Ingest = ClusterReports{}

// SourceOf implements collector.Ingest.
func (c ClusterReports) SourceOf(ctx context.Context, tenant uuid.UUID, name string, policy *domain.IngestionPolicy) (uuid.UUID, error) {
	return c.g.store.SaveScanSourceRecord(ctx, &domain.ScanSource{TenantID: tenant, Name: name, Type: "cluster", IngestionPolicy: policy})
}

// Start implements collector.Ingest. The runs of a cluster are not counted with the tenant's uploads of an hour: nobody chose their
// number, and the collector bounds them. The limits of size are the tenant's.
func (c ClusterReports) Start(ctx context.Context, tenant uuid.UUID, r collector.Report) (uuid.UUID, uuid.UUID, error) {
	g := c.g
	no := func(all bool, reason, format string, args ...any) (uuid.UUID, uuid.UUID, error) {
		return uuid.Nil, uuid.Nil, &collector.NotStarted{Reason: reason, Message: fmt.Sprintf(format, args...), All: all}
	}
	if g.objects == nil {
		return no(true, ReportIngestNoObjectStorage, "object storage is not configured on this server")
	}
	parser, missing := g.readyParser(ctx, tenant, r.Parser)
	if missing != nil {
		return no(true, missing.Reason, "%s", missing.Message)
	}
	src, err := g.store.GetScanSource(ctx, tenant, r.SourceID)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	if id := parser.Descriptor().ID; !src.IngestionPolicy.AcceptsFormat(id) {
		return no(true, ReportIngestFormatNotAccepted, "%s", notAcceptedDetail(src.IngestionPolicy, id))
	}
	size := int64(len(r.Body))
	limit, _ := g.quotasOf(ctx, tenant).ReportBytes(g.maxReportBytes)
	if limit = src.IngestionPolicy.ReportLimit(limit); size > limit {
		return no(false, ReportIngestTooLarge, "the reports of %s are %d bytes together; the limit is %d", r.Workload.Key(), size, limit)
	}
	id, now := domain.NewID(), time.Now().UTC()
	upload := &domain.Upload{
		ID: id, TenantID: tenant, ScanSourceID: r.SourceID,
		// Of this look alone: content that was there before and comes back is news again.
		IdempotencyKey: "cluster-report/" + id.String(),
		ObjectRef:      fmt.Sprintf("tenants/%s/uploads/%04d/%02d/%02d/%s", tenant, now.Year(), int(now.Month()), now.Day(), id), // D9
		SHA256:         r.SHA256, SizeBytes: size, FormatHint: r.Parser,
		Context: domain.UploadContext{Application: r.Application, ClusterReport: &domain.ClusterReportRef{Workload: r.Workload, Resource: r.Resource}},
		Status:  "completed", CreatedAt: now,
	}
	if err := g.objects.Write(ctx, upload.ObjectRef, r.Body, "application/json"); err != nil {
		return uuid.Nil, uuid.Nil, fmt.Errorf("storing a report of a cluster: %w", err)
	}
	cat := g.categoryOf(ctx, upload)
	var runID, assetID uuid.UUID
	err = g.store.InTenantTx(ctx, tenant, func(st Store) error {
		if err := st.CreateUpload(ctx, upload); err != nil {
			return err
		}
		var err error
		if runID, err = g.startRunTx(ctx, st, tenant, upload, cat, nil); err != nil {
			return err
		}
		asset, err := st.LookupAsset(ctx, tenant, domain.AssetWorkload, r.Workload.Key())
		if err != nil {
			return err
		}
		assetID = asset.ID
		if asset.Active {
			return nil
		}
		return st.SetAssetActive(ctx, tenant, assetID, true) // it was gone, and is back
	})
	if err != nil {
		if derr := g.objects.Delete(context.WithoutCancel(ctx), upload.ObjectRef); derr != nil {
			slog.WarnContext(ctx, "a stored report has no run and could not be deleted", "object", upload.ObjectRef, "err", derr)
		}
		if errors.Is(err, ErrApplicationNotFound) { // deleted since the collector looked
			return no(false, ReportIngestApplicationNotFound, "there is no application %q in this tenant", r.Application)
		}
		return uuid.Nil, uuid.Nil, err
	}
	if _, tx := g.queue.(jobs.TxParseEnqueuer); !tx && g.queue != nil {
		_ = g.queue.EnqueueParse(ctx, jobs.ParseJobArgs{IngestRunID: runID, TenantID: tenant})
	}
	return runID, assetID, nil
}

// Gone implements collector.Ingest.
func (c ClusterReports) Gone(ctx context.Context, source uuid.UUID, was domain.ClusterReportState) (int, error) {
	closed := 0
	err := c.g.store.InTenantTx(ctx, was.TenantID, func(st Store) error {
		if was.RunID != nil {
			run, err := st.GetIngestRun(ctx, was.TenantID, *was.RunID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if err == nil && run != nil && !run.Status.IsTerminal() {
				return collector.ErrBusy
			}
		}
		var err error
		if closed, err = c.g.processor.engine.CloseGone(ctx, st, was.TenantID, source, was.AssetID, was.Resource,
			was.Workload.Key()+" is no longer in the cluster"); err != nil {
			return err
		}
		return st.SetAssetActive(ctx, was.TenantID, was.AssetID, false)
	})
	return closed, err
}
