package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/integrations"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
	"rampart/internal/store"
	"rampart/internal/wasmstore"
)

// Reasons a ReportIngest has no run yet (D177); the operator writes them to the resource's status.
const (
	ReportIngestObjectOutsideTenant = "ObjectOutsideTenant"
	ReportIngestObjectNotFound      = "ObjectNotFound"
	ReportIngestTooLarge            = "ReportTooLarge"
	ReportIngestOverQuota           = "QuotaExceeded"
	ReportIngestSHA256Mismatch      = "SHA256Mismatch"
	ReportIngestUnknownParser       = "UnknownParser"
	ReportIngestParserUnavailable   = "ParserUnavailable"
	ReportIngestApplicationNotFound = "ApplicationNotFound"
	ReportIngestNoObjectStorage     = "ObjectStorageNotConfigured"
	ReportIngestFailed              = "StartFailed"
)

// ReportIngestNotStarted says why a ReportIngest has no run. Permanent ones do not change until the spec does;
// the others (the object or the application may appear, a module may be installed) are tried again.
type ReportIngestNotStarted struct {
	Reason    string
	Message   string
	Permanent bool
}

func (e *ReportIngestNotStarted) Error() string { return e.Reason + ": " + e.Message }

// SetRawBucket names the raw bucket, which a ReportIngest's bucket must match when it names one (D20).
func (g *Gateway) SetRawBucket(name string) { g.rawBucket = name }

// StartReportIngest starts the ingest run a ReportIngest asks for (docs/04, A3, D177): the report is already in
// the raw bucket, under the tenant's prefix, so it becomes an upload that is complete from the start, and then the
// run the presigned `complete` would make, through the same claim, asset, track and parse job. It runs once per
// resource and spec: the upload's idempotency key is the resource and a hash of its spec. The object is read once
// here to take its SHA-256 (or check the one the spec gives); the worker checks it again before parsing (D9).
func (g *Gateway) StartReportIngest(ctx context.Context, tenantID uuid.UUID, namespace, name string, sp domain.ReportIngestSpec) (uuid.UUID, error) {
	key := domain.ReportIngestUploadKey(namespace, name, sp)
	if u, err := g.store.FindUploadByKey(ctx, tenantID, key); err == nil && u != nil {
		if run, _ := g.store.FindRunByUpload(ctx, tenantID, u.ID); run != nil {
			return run.ID, nil
		}
	}
	if g.objects == nil {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestNoObjectStorage, Message: "object storage is not configured on this server"}
	}
	if err := domain.CheckReportIngestObject(sp, tenantID, g.rawBucket); err != nil {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestObjectOutsideTenant, Message: err.Error(), Permanent: true}
	}
	// Fail fast (AGENTS.md section 1): a parser this server does not have, or whose module is not installed, makes no
	// upload, asset or run.
	if _, no := g.readyParser(ctx, tenantID, sp.Parser); no != nil {
		return uuid.Nil, no
	}
	size, err := g.objects.Stat(ctx, sp.ObjectKey)
	if errors.Is(err, objectstore.ErrNotFound) {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestObjectNotFound, Message: fmt.Sprintf("there is no object %s in the raw bucket yet", sp.ObjectKey)}
	}
	if err != nil {
		return uuid.Nil, err
	}
	if size > g.maxReportBytes {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestTooLarge, Message: fmt.Sprintf("the object is %d bytes; the limit is %d (ingest.maxReportBytes)", size, g.maxReportBytes), Permanent: true}
	}
	// The tenant's own limits (D233). Neither is final: the hour passes, and a quota can be raised without a change to this
	// resource. An upload over HTTP is counted by the middleware; this one is counted when its run has started.
	quotas := g.quotasOf(ctx, tenantID)
	if limit, own := quotas.ReportBytes(g.maxReportBytes); own && size > limit {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestOverQuota, Message: fmt.Sprintf("the object is %d bytes; the tenant accepts up to %d (Tenant.spec.quotas.maxReportBytes)", size, limit)}
	}
	hour := time.Now().UTC().Truncate(domain.UploadsQuotaWindow)
	perHour, _ := quotas.UploadsPerHour(g.uploadsPerHour)
	if used, err := g.store.GetQuotaUsage(ctx, tenantID, domain.UploadsQuotaKey, hour); err == nil && used >= perHour { // a counter that cannot be read blocks nothing (D73)
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestOverQuota, Message: fmt.Sprintf("the tenant has used its %d uploads of this hour; it is started after %s", perHour, hour.Add(domain.UploadsQuotaWindow).Format(time.RFC3339))}
	}
	sum, err := g.objectSHA256(ctx, sp.ObjectKey)
	if err != nil {
		return uuid.Nil, err
	}
	if sp.SHA256 != "" && sp.SHA256 != sum {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestSHA256Mismatch, Message: "the object's SHA-256 is not the one spec.sha256 gives", Permanent: true}
	}

	upload := &domain.Upload{
		ID: domain.NewID(), TenantID: tenantID, IdempotencyKey: key, ObjectRef: sp.ObjectKey, SHA256: sum, SizeBytes: size,
		FormatHint: sp.Parser, Context: sp.UploadContext(), Options: domain.UploadOptions{NoClose: sp.Ephemeral},
		Status: "completed", CreatedAt: time.Now().UTC(),
	}
	cat := g.categoryOf(ctx, upload)
	var runID uuid.UUID
	created := false
	err = g.store.InTenantTx(ctx, tenantID, func(st Store) error {
		if err := st.CreateUpload(ctx, upload); err != nil {
			if errors.Is(err, store.ErrUploadExists) { // another replica started it between our read and now
				if u, _ := st.FindUploadByKey(ctx, tenantID, key); u != nil {
					if run, _ := st.FindRunByUpload(ctx, tenantID, u.ID); run != nil {
						runID = run.ID
					}
				}
				return nil
			}
			return err
		}
		var serr error
		runID, serr = g.startRunTx(ctx, st, tenantID, upload, cat, nil)
		created = serr == nil
		return serr
	})
	if errors.Is(err, ErrApplicationNotFound) {
		return uuid.Nil, &ReportIngestNotStarted{Reason: ReportIngestApplicationNotFound,
			Message: fmt.Sprintf("there is no application %q in this tenant; declare it with an Application resource", sp.ApplicationSlug)}
	}
	if err != nil {
		return uuid.Nil, err
	}
	if created {
		if _, err := g.store.IncrementQuota(ctx, tenantID, domain.UploadsQuotaKey, hour, 1); err != nil {
			slog.WarnContext(ctx, "an upload was not counted", "tenant", tenantID, "err", err)
		}
	}
	if _, tx := g.queue.(jobs.TxParseEnqueuer); !tx && g.queue != nil && runID != uuid.Nil {
		_ = g.queue.EnqueueParse(ctx, jobs.ParseJobArgs{IngestRunID: runID, TenantID: tenantID})
	}
	return runID, nil
}

// readyParser is the parser of a name, when this server has it and its module is installed.
func (g *Gateway) readyParser(ctx context.Context, tenantID uuid.UUID, name string) (integrations.ParserContract, *ReportIngestNotStarted) {
	var parser integrations.ParserContract
	if g.parsers != nil {
		parser = g.parsers.byName(ctx, tenantID, name)
	}
	if parser == nil {
		return nil, &ReportIngestNotStarted{Reason: ReportIngestUnknownParser, Message: fmt.Sprintf("no parser is named %q on this server", name), Permanent: true}
	}
	if mr, ok := parser.(interface{ RequiredModules() []string }); ok {
		if names := mr.RequiredModules(); len(names) > 0 && !wasmstore.Default().Has(names...) {
			return nil, &ReportIngestNotStarted{Reason: ReportIngestParserUnavailable,
				Message: fmt.Sprintf("%s needs a WASM module that is not installed here (parsers.delivery in the chart)", parser.Descriptor().ID)}
		}
	}
	return parser, nil
}

// objectSHA256 reads an object once and returns its SHA-256, bounded by the report limit.
func (g *Gateway) objectSHA256(ctx context.Context, key string) (string, error) {
	rc, err := g.objects.Open(ctx, key)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(rc, g.maxReportBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReportIngestSource is what the ReportIngest loop reads and writes, as the system role.
type ReportIngestSource interface {
	ListTenantIDs(ctx context.Context) ([]uuid.UUID, error)
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	domain.ReportIngestStateStore
}

// ReportIngestRound starts the runs of every tenant's ReportIngest resources that have none yet, and records what
// happened for the operator. A resource refused for good is not looked at again until its spec changes.
func ReportIngestRound(ctx context.Context, g *Gateway, src ReportIngestSource, log *slog.Logger) {
	tenants, err := src.ListTenantIDs(ctx)
	if err != nil {
		log.Warn("report ingest: listing tenants failed", "error", err)
		return
	}
	for _, t := range tenants {
		objs, err := src.ListPoliciesByKind(ctx, t, domain.ReportIngestKind)
		if err != nil {
			log.Warn("report ingest: listing resources failed", "tenant", t, "error", err)
			continue
		}
		for _, o := range objs {
			if o.Origin != "tenant" || !o.InForce || o.Error != "" {
				continue
			}
			sp, err := domain.ParseReportIngestSpec(o.Spec)
			if err != nil {
				continue
			}
			key := domain.ReportIngestUploadKey(o.Namespace, o.Name, sp)
			prev, _ := src.GetReportIngestState(ctx, t, o.Namespace, o.Name)
			if prev != nil && prev.UploadKey == key && (prev.IngestRunID != nil || prev.Reason == ReportIngestObjectOutsideTenant ||
				prev.Reason == ReportIngestUnknownParser || prev.Reason == ReportIngestTooLarge || prev.Reason == ReportIngestSHA256Mismatch) {
				continue // started, or refused for good, for this spec
			}
			state := domain.ReportIngestState{Namespace: o.Namespace, Name: o.Name, UploadKey: key}
			runID, err := g.StartReportIngest(ctx, t, o.Namespace, o.Name, sp)
			var ns *ReportIngestNotStarted
			switch {
			case err == nil:
				state.IngestRunID = &runID
			case errors.As(err, &ns):
				state.Reason, state.Message = ns.Reason, ns.Message
			default:
				state.Reason, state.Message = ReportIngestFailed, "the run could not be started; it is tried again"
				log.Warn("report ingest: starting the run failed", "tenant", t, "namespace", o.Namespace, "name", o.Name, "error", err)
			}
			if prev != nil && prev.UploadKey == state.UploadKey && prev.Reason == state.Reason && prev.Message == state.Message && state.IngestRunID == nil {
				continue // nothing new to say
			}
			if err := src.SaveReportIngestState(ctx, t, state); err != nil {
				log.Warn("report ingest: recording the state failed", "tenant", t, "error", err)
			}
		}
	}
}

// RunReportIngestLoop runs ReportIngestRound every interval while ctx lives; with a pool, one replica at a time.
func RunReportIngestLoop(ctx context.Context, g *Gateway, src ReportIngestSource, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	const lockKey = int64(0x52414d50_52494e47) // "RAMPRING"
	round := func() {
		if pool != nil {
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
		}
		ReportIngestRound(ctx, g, src, log)
	}
	round()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			round()
		}
	}
}
