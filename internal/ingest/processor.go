package ingest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"io"
	"iter"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"rampart/internal/automation"
	"rampart/internal/domain"
	"rampart/internal/integrations"
	"rampart/internal/jobs"
	"rampart/internal/normalize"
	"rampart/internal/objectstore"
	"rampart/internal/sbom"
	"rampart/internal/store"
	"rampart/internal/telemetry"
)

// Typed failure codes of an ingest run (ingest_run.error, D17).
const (
	ErrCodeSizeMismatch      = "size_mismatch"
	ErrCodeSHA256Mismatch    = "sha256_mismatch"
	ErrCodeParse             = "parse_error"
	ErrCodeUnsupportedFormat = "unsupported_format"
	ErrCodeFormatMismatch    = "format_mismatch"
	ErrCodeFormatNotAccepted = "format_not_accepted" // the source's acceptedFormats does not list the parser (D224)
	// ErrCodeVEXDocument: a VEX document is a set of decisions, not a scan report (docs/16 D47).
	ErrCodeVEXDocument      = "vex_document"
	ErrCodeReportTooLarge   = "report_too_large"
	ErrCodeSBOMTooLarge     = "sbom_too_large"
	ErrCodeRetriesExhausted = "retries_exhausted"
	ErrCodeMergeFailed      = "merge_failed"
	ErrCodeCloseFailed      = "close_failed"
	ErrCodeObjectMissing    = "object_missing"
)

// IngestNotificationRouter routes findings from an ingest run to configured tenant connectors (Milestone 3.1, D25).
type IngestNotificationRouter interface {
	RouteIngestRunFindings(ctx context.Context, tenantID uuid.UUID, appName string, findings []*domain.Finding) []error
	RoutePolicyNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, severity, appName string, connectors []string) []error
}

// Processor turns one uploaded report into findings: verify, stream-parse, merge in batches, close
// (D2, D9, D13, D15). The ingest worker and the direct-upload endpoint share it, so both follow
// exactly the same rules.
type Processor struct {
	store        Store
	engine       *Engine
	registry     *integrations.Registry
	parsers      *parserSet
	objects      objectstore.Store
	logger       *slog.Logger
	router       IngestNotificationRouter
	analysis     AnalysisTrigger
	batchRows    int
	maxReport    int64
	maxSBOMBytes int64
}

// NewProcessor creates a Processor with the documented defaults: 5 000 rows per batch (D2), a 512 MiB
// report cap (D6) and a 256 MiB SBOM cap (D15).
func NewProcessor(store Store, registry *integrations.Registry, objects objectstore.Store, logger *slog.Logger) *Processor {
	if logger == nil {
		logger = slog.Default()
	}
	if registry == nil {
		registry = integrations.DefaultRegistry()
	}
	return &Processor{store: store, engine: NewEngine(store), registry: registry, parsers: newParserSet(registry, store), objects: objects, logger: logger,
		batchRows: 5000, maxReport: 512 << 20, maxSBOMBytes: 256 << 20}
}

// AnalysisTrigger is told when an SBOM was stored, so that the analyzers can look at it (internal/analysis).
type AnalysisTrigger interface {
	SBOMStored(ctx context.Context, tenantID, sbomID uuid.UUID)
}

// SetAnalysisTrigger makes the processor start the analysis of every SBOM it stores. Without one, an SBOM is stored and nothing looks at it
// until the scheduled sweep does, or a person asks.
func (p *Processor) SetAnalysisTrigger(t AnalysisTrigger) { p.analysis = t }

// SetScorer makes the processor store each finding's risk score, band and SLA (internal/scoring).
func (p *Processor) SetScorer(s Scorer) { p.engine.SetScorer(s) }

// SetNotificationRouter configures the router to dispatch findings notifications upon run completion (D25, Milestone 3.1).
func (p *Processor) SetNotificationRouter(r IngestNotificationRouter) { p.router = r }

// SetLimits overrides the batch size and the size caps (ingest.batchRows, ingest.maxReportBytes).
func (p *Processor) SetLimits(batchRows int, maxReport int64) {
	if batchRows > 0 {
		p.batchRows = batchRows
	}
	if maxReport > 0 {
		p.maxReport = maxReport
	}
}

// StreamSource gives a fresh reader of the report each time it is called (the report is read once
// to verify it and once to parse it, so neither pass holds it in memory).
type StreamSource func(ctx context.Context) (io.ReadCloser, error)

// ProcessParams describes one run to process.
type ProcessParams struct {
	Run             *domain.IngestRun
	Parser          integrations.ParserContract
	ScannerOverride string // names the scanner when the report has no findings to read it from
	ScanFinished    time.Time
	IsEphemeral     bool
	NoClose         bool            // D22: token scope no_close prevents closing missing findings
	NoMassHold      bool            // D202: a close of any size applies, when a changed rule and not a new report caused it
	MinSeverity     domain.Severity // D22: token scope min_sev; the stricter of it and the source's minimumSeverity applies
	IsSBOM          bool
	Open            StreamSource
}

// Result is the outcome of a processed run.
type Result struct {
	Status domain.IngestRunStatus
	Reason string
	Stats  domain.IngestStats
	// Components is the number of SBOM components stored, for SBOM reports.
	Components int
}

type famState struct {
	scope CloseScope
	buf   []StagedRecord
	stale bool
}

// Process streams the report and applies it. Findings committed by earlier batches are kept when a
// later step fails, and nothing is closed (D2). Errors that retrying cannot fix are *jobs.PermanentError.
func (p *Processor) Process(ctx context.Context, pp ProcessParams) (Result, error) {
	if pp.IsSBOM {
		dr, extracts := pp.Parser.(documentReader)
		if !extracts || !dr.ExtractsVulnerabilities() {
			return p.processSBOM(ctx, pp)
		}
		return p.processSBOMWithFindings(ctx, pp, dr)
	}
	run := pp.Run
	policy, err := scopePolicy(ctx, p.store, CloseScope{TenantID: run.TenantID, ScanSourceID: run.ScanSourceID})
	if err != nil {
		return Result{}, err
	}
	pp.MinSeverity = policy.StricterSeverity(pp.MinSeverity)
	if pp.IsEphemeral {
		base, err := p.resolveBaseline(ctx, run, policy)
		if err != nil {
			return Result{}, err
		}
		return p.processEphemeral(ctx, pp, base)
	}
	parserID := pp.Parser.Descriptor().ID
	recs := &recordErrors{}
	parseCtx := domain.ParseContext{
		TenantID: run.TenantID, ScanSourceID: run.ScanSourceID, ScannerFamily: parserID, Track: run.Track, UploadContext: run.Context,
		RecordError: recs.add,
	}
	var version toolVersion
	named := namedScanners(&parseCtx, &version)
	fams := map[string]*famState{}
	var order []string
	var stats domain.IngestStats
	var total MergeOutcome
	var fresh []*domain.IngestRunResult // created or reactivated by this run (D26)
	opts := MergeOptions{
		FieldMerge: policy.Merge(), DoNotReactivate: !policy.Reactivates(), MinimumSeverity: pp.MinSeverity,
		ScanFinished: pp.ScanFinished, IsEphemeral: pp.IsEphemeral,
	}

	getFam := func(family string) (*famState, error) {
		if f, ok := fams[family]; ok {
			return f, nil
		}
		f := &famState{scope: CloseScope{TenantID: run.TenantID, ScanSourceID: run.ScanSourceID, ScannerFamily: family, AssetID: run.AssetID, Track: run.Track}}
		if err := p.store.RecordRunScope(ctx, &domain.IngestRunScope{
			IngestRunID: run.ID, TenantID: run.TenantID, ScanSourceID: run.ScanSourceID, ScannerFamily: family, AssetID: run.AssetID, Track: run.Track,
		}); err != nil {
			return nil, err
		}
		fams[family] = f
		order = append(order, family)
		return f, nil
	}
	flush := func(f *famState) error {
		if len(f.buf) == 0 || f.stale {
			f.buf = f.buf[:0]
			return nil
		}
		out, err := p.engine.MergeBatchWithOptions(ctx, f.scope, run.ID, run.ApplicationID, f.buf, opts)
		f.buf = f.buf[:0]
		if errors.Is(err, ErrRunStale) {
			f.stale = true // stored, visible, not merged, nothing closed for this scope (D13)
			return nil
		}
		if err != nil {
			return err
		}
		total.Created += out.Created
		total.Updated += out.Updated
		total.Untouched += out.Untouched
		total.Reactivated += out.Reactivated
		total.SkippedMinSeverity += out.SkippedMinSeverity
		fresh = append(fresh, out.Fresh...)
		return nil
	}

	rc, err := pp.Open(ctx)
	if err != nil {
		return Result{}, p.openError(err)
	}
	reader := bufio.NewReaderSize(scrubNUL(io.LimitReader(rc, p.maxReport+1)), 256<<10)
	var parseErr error
	for raw, perr := range pp.Parser.Parse(ctx, reader, parseCtx) {
		if perr != nil {
			parseErr = perr
			break
		}
		stats.Parsed++
		version.saw(firstNonEmpty(raw.ScannerFamily, parserFamily(parserID)), raw.ScannerVersion)
		if raw.Category == domain.CategorySecret {
			run.HoldsSecrets = true // its raw report names the secret, so it is kept for less time (D53)
		}
		family := firstNonEmpty(pp.ScannerOverride, raw.ScannerFamily, parserID) // D11: the tool, not the parser
		fp := normalize.ComputeFingerprint(normalize.FingerprintParams{
			TenantID: run.TenantID, AssetID: run.AssetID, ApplicationID: run.ApplicationID, Track: run.Track,
			Scope: normalize.ScopeAsset, Family: family, Category: raw.Category, RuleID: raw.RuleID, RawFinding: raw,
		})
		f, err := getFam(family)
		if err != nil {
			_ = rc.Close()
			return Result{}, err
		}
		redactFindingFields(&raw)
		rec := stagedRecord(raw, family, fp, pp.ScanFinished)
		rec.Attributes, rec.RawPayload = redactEvidence(raw) // D42: never store a secret, whatever the parser emitted (docs/51 1.1)
		f.buf = append(f.buf, rec)
		if len(f.buf) >= p.batchRows {
			if err := flush(f); err != nil {
				_ = rc.Close()
				return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
			}
		}
	}
	_ = rc.Close()
	if parseErr != nil {
		return Result{Stats: stats}, &jobs.PermanentError{Code: ErrCodeParse, Err: parseErr}
	}
	run.ScannerVersion = firstNonEmpty(version.one(), run.ScannerVersion)
	// A tool that found nothing is in the report all the same: its scope closes what it reported before (D226).
	for _, family := range *named {
		if _, err := getFam(firstNonEmpty(pp.ScannerOverride, family)); err != nil {
			return Result{}, err
		}
	}
	// No finding, and a parser that does not name the tool: the scope is the named scanner or the parser's name, which is the
	// family its findings carry (`trivy`, not the id `cluster:trivy`; docs/51 step 2.7: with the id, it closed nothing).
	if len(order) == 0 {
		if _, err := getFam(firstNonEmpty(pp.ScannerOverride, parserFamily(parserID))); err != nil {
			return Result{}, err
		}
	}
	for _, name := range order {
		if err := flush(fams[name]); err != nil {
			return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
		}
	}

	status, reason := domain.RunCompleted, ""
	stale := 0
	closed := 0
	var held []*domain.HeldClose // the closes that wait for a decision
	for _, name := range order {
		f := fams[name]
		if f.stale {
			stale++
			continue
		}
		if recs.n > 0 { // D13: a report with records we could not read may be missing findings; report even when NoClose/ephemeral (03-037)
			if reason != "close_held" {
				status, reason = domain.RunCompletedWithErrors, "record_errors"
			}
			continue
		}
		if pp.IsEphemeral || pp.NoClose { // D10: no close for ephemeral runs; D22: token scope no_close
			continue
		}
		res, err := p.engine.CloseScopeStepWithOrdering(ctx, f.scope, run.ID, pp.ScanFinished, !pp.NoMassHold)
		if errors.Is(err, ErrRunStale) {
			f.stale = true
			stale++
			continue
		}
		if err != nil {
			return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeCloseFailed, err)
		}
		closed += res.Closed
		// D83: this run now describes the scope, so an older pending hold of it is no longer a decision to take.
		if sup, ok := p.store.(interface {
			SupersedeHeldCloses(ctx context.Context, tenantID uuid.UUID, scope domain.CloseScope, byRunID uuid.UUID) (int, error)
		}); ok {
			if _, err := sup.SupersedeHeldCloses(ctx, run.TenantID, f.scope, run.ID); err != nil {
				slog.Warn("ingest: failed to supersede older held closes", "error", err, "run_id", run.ID)
			}
		}
		if res.HeldForConfirmation { // D22: a held close is reported, not applied
			status, reason = domain.RunCompletedWithErrors, "close_held"
			heldClose := &domain.HeldClose{
				ID:          domain.NewID(),
				TenantID:    run.TenantID,
				IngestRunID: run.ID,
				Scope:       f.scope,
				FindingIDs:  res.HeldFindingIDs,
				CreatedAt:   time.Now().UTC(),
			}
			if err := p.store.CreateHeldClose(ctx, run.TenantID, heldClose); err != nil {
				return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeCloseFailed, err)
			}
			held = append(held, heldClose)
		}
	}
	if stale == len(order) {
		return Result{Status: domain.RunStale, Stats: stats}, nil
	}
	stats.Created, stats.Updated, stats.Untouched, stats.Reactivated, stats.Closed =
		total.Created, total.Updated, total.Untouched, total.Reactivated, closed
	stats.SkippedMinSeverity = total.SkippedMinSeverity
	stats.RecordErrors = recs.n
	if err := p.saveRecordErrors(ctx, run, recs); err != nil {
		return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
	}
	// Persist fresh results durably: per-batch results were already upserted atomically inside MergeBatchWithOptions.
	// Reload the full durable set on retry, and reconcile is_new against findings since accepted or decided (Qodo PR#137 M7).
	if up, ok := p.store.(interface {
		UpsertRunResults(ctx context.Context, tenantID, runID uuid.UUID, results []*domain.IngestRunResult) error
	}); ok {
		if err := up.UpsertRunResults(ctx, run.TenantID, run.ID, fresh); err != nil {
			return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
		}
		if lr, lok := p.store.(interface {
			ListRunResults(ctx context.Context, tenantID, runID uuid.UUID) ([]*domain.IngestRunResult, error)
		}); lok {
			if durable, lerr := lr.ListRunResults(ctx, run.TenantID, run.ID); lerr == nil && len(durable) > 0 {
				var newKeys []string
				for _, r := range durable {
					if r.IsNew {
						newKeys = append(newKeys, r.FindingKey)
					}
				}
				if len(newKeys) > 0 {
					if byKey, gerr := p.store.GetFindingsByKeys(ctx, run.TenantID, newKeys); gerr == nil {
						var reconciled []*domain.IngestRunResult
						for _, r := range durable {
							if r.IsNew {
								if f := byKey[r.FindingKey]; f != nil && !f.State.IsActive() {
									r.IsNew = false
									reconciled = append(reconciled, r)
								}
							}
						}
						if len(reconciled) > 0 {
							_ = p.store.ReplaceRunResults(ctx, run.TenantID, run.ID, durable)
						}
					}
				}
				fresh = durable
			}
		}
	} else if err := p.store.ReplaceRunResults(ctx, run.TenantID, run.ID, fresh); err != nil {
		return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
	}
	p.applyCodeowners(ctx, run) // before routing, so a notification names the owner

	res := Result{Status: status, Reason: reason, Stats: stats}
	if p.router != nil && len(fresh) > 0 && (status == domain.RunCompleted || status == domain.RunCompletedWithErrors) {
		p.routeRunFindings(ctx, run, fresh)
	}
	p.announceHeld(ctx, run, held)
	p.announceAutomation(ctx, run.TenantID, run.ID)
	return res, nil
}

// applicationName is what the messages about a run call its application.
func (p *Processor) applicationName(ctx context.Context, run *domain.IngestRun) string {
	if appStore, ok := p.store.(interface {
		GetApplication(context.Context, uuid.UUID, uuid.UUID) (*domain.Application, error)
	}); ok {
		if app, err := appStore.GetApplication(ctx, run.TenantID, run.ApplicationID); err == nil && app != nil && app.Name != "" {
			return app.Name
		}
	}
	return run.ApplicationID.String()
}

// announceHeld says once per run, in the app and through the connectors, that closing findings waits for a decision (D251).
// It comes after everything that can fail the run, so a retried run does not say it twice.
func (p *Processor) announceHeld(ctx context.Context, run *domain.IngestRun, held []*domain.HeldClose) {
	if len(held) == 0 {
		return
	}
	findings := 0
	for _, h := range held {
		findings += len(h.FindingIDs)
	}
	app := p.applicationName(ctx, run)
	link := "/workflow?tab=held_closes&sel=" + held[0].ID.String()
	if len(held) > 1 {
		link = "/workflow?tab=held_closes&run_id=" + run.ID.String()
	}
	n := &domain.Notification{ID: domain.NewID(), TenantID: run.TenantID, Kind: domain.NotifyCloseHeld, CreatedAt: time.Now().UTC(), Link: link,
		Title: fmt.Sprintf("Closing %d findings of %s waits for a decision", findings, app),
		Body: fmt.Sprintf("The run %s no longer reports them. They stay open until somebody confirms that they are gone, or discards the close.",
			run.ID.String()[:8])}
	if st, ok := p.store.(interface {
		CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
	}); ok {
		if err := st.CreateNotification(ctx, run.TenantID, n); err != nil {
			p.logger.WarnContext(ctx, "the notification about a held close was not stored", "run", run.ID, "tenant", run.TenantID, "error", err)
		}
	}
	if p.router == nil {
		return
	}
	for _, err := range p.router.RoutePolicyNotification(ctx, run.TenantID, n, string(domain.SeverityHigh), app, nil) {
		p.logger.WarnContext(ctx, "the message about a held close was not sent", "run", run.ID, "tenant", run.TenantID, "error", err)
	}
}

func (p *Processor) routeRunFindings(ctx context.Context, run *domain.IngestRun, fresh []*domain.IngestRunResult) {
	appName := p.applicationName(ctx, run)

	keys := make([]string, 0, len(fresh))
	for _, res := range fresh {
		keys = append(keys, res.FindingKey)
	}

	var findingsList []*domain.Finding
	if finder, ok := p.store.(interface {
		GetFindingsByKeys(context.Context, uuid.UUID, []string) (map[string]*domain.Finding, error)
	}); ok {
		if fMap, err := finder.GetFindingsByKeys(ctx, run.TenantID, keys); err == nil && len(fMap) > 0 {
			for _, res := range fresh {
				if f, found := fMap[res.FindingKey]; found {
					findingsList = append(findingsList, f)
				}
			}
		}
	}

	// No stand-ins: a made-up finding with a random id gives a link to nothing (docs/23 K4). If the findings cannot
	// be read, nothing is sent and the run says so in the log.
	if len(findingsList) == 0 {
		p.logger.Warn("routing ingest run findings: the new findings could not be loaded; no notification sent",
			"run", run.ID, "tenant", run.TenantID, "new", len(fresh))
		return
	}

	if errs := p.router.RouteIngestRunFindings(ctx, run.TenantID, appName, findingsList); len(errs) > 0 {
		p.logger.Warn("routing ingest run findings encountered errors",
			"run", run.ID, "tenant", run.TenantID, "errors", len(errs))
	}
}

// applyCodeowners matches the application's CODEOWNERS file against its findings after a run (D186), so a new finding
// has its code owners as soon as it exists. A failure is logged, not fatal: the findings are stored, and the next run or
// the next PUT of the file applies it.
func (p *Processor) applyCodeowners(ctx context.Context, run *domain.IngestRun) {
	co, ok := p.store.(interface {
		ApplyApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (store.CodeownersApplied, error)
	})
	if !ok {
		return
	}
	if _, err := co.ApplyApplicationCodeowners(ctx, run.TenantID, run.ApplicationID); err != nil {
		p.logger.Warn("applying CODEOWNERS after an ingest run failed", "run", run.ID, "tenant", run.TenantID, "error", err)
	}
}

// maxRecordErrors is how many unreadable records a run keeps; the count is of all of them.
const maxRecordErrors = 100

// recordErrors collects the records a parser could not read.
type recordErrors struct {
	n    int
	kept []domain.RecordError
}

func (r *recordErrors) add(e domain.RecordError) {
	r.n++
	if len(r.kept) < maxRecordErrors {
		r.kept = append(r.kept, e)
	}
}

// save stores what a run could not read, if the store keeps it.
func (p *Processor) saveRecordErrors(ctx context.Context, run *domain.IngestRun, rec *recordErrors) error {
	if w, ok := p.store.(interface {
		ReplaceRunErrors(ctx context.Context, tenantID, runID uuid.UUID, errs []domain.RecordError) error
	}); ok {
		return w.ReplaceRunErrors(ctx, run.TenantID, run.ID, rec.kept)
	}
	return nil
}

func (p *Processor) openError(err error) error {
	if errors.Is(err, objectstore.ErrNotFound) {
		return fmt.Errorf("%s: %w", ErrCodeObjectMissing, err) // may be eventual consistency: retried
	}
	return err
}

// sbomReader is what an SBOM parser offers the processor: the assets of a document, never findings.
type sbomReader interface {
	ParseSBOM(ctx context.Context, r io.Reader) (*domain.SBOM, []domain.SBOMComponent, []domain.DependencyEdge, error)
}

// processSBOM handles a run whose parser is an SBOM reader. An SBOM is an inventory of assets, not a scan: it
// produces no findings, so it takes no part in the merge, the scan-finished clock or the close of a scope (docs/34
// C8). Reading it wrongly fails the run instead of storing a part of it. An ephemeral run (a pull request, a feature
// branch) changes nothing in the inventory (D10), so its SBOM is read for the verdict of the run and not stored.
func (p *Processor) processSBOM(ctx context.Context, pp ProcessParams) (Result, error) {
	reader, ok := pp.Parser.(sbomReader)
	if !ok {
		return Result{}, &jobs.PermanentError{Code: ErrCodeUnsupportedFormat, Err: fmt.Errorf("parser %q is not an SBOM reader", pp.Parser.Descriptor().ID)}
	}
	if pp.IsEphemeral {
		return Result{Status: domain.RunCompleted}, nil
	}
	n, vex, err := p.saveSBOM(ctx, pp.Run, pp.Parser.Descriptor().ID, reader, pp.Open)
	if err != nil {
		return Result{}, err
	}
	return Result{Status: domain.RunCompleted, Components: n, Stats: domain.IngestStats{VEXApplied: vex.applied, VEXSkipped: vex.skipped}}, nil
}

// documentReader is an SBOM reader whose spec turns the vulnerabilities a document states into findings
// (options.extractVulnerabilities, D131).
type documentReader interface {
	ExtractsVulnerabilities() bool
	ParseDocument(ctx context.Context, r io.Reader) (*sbom.Document, error)
}

// processSBOMWithFindings is the run of an SBOM whose reader extracts vulnerabilities: the document is read once, the
// inventory is stored as for any SBOM (not for an ephemeral run), and the vulnerabilities then go through the same merge
// as the findings of a scanner, in the family "sbom-<format>". The inventory and the findings come from one read, so
// they cannot disagree.
func (p *Processor) processSBOMWithFindings(ctx context.Context, pp ProcessParams, dr documentReader) (Result, error) {
	rc, err := pp.Open(ctx)
	if err != nil {
		return Result{}, p.openError(err)
	}
	data, err := io.ReadAll(scrubNUL(io.LimitReader(rc, p.maxSBOMBytes+1)))
	_ = rc.Close()
	if err != nil {
		return Result{}, err
	}
	if int64(len(data)) > p.maxSBOMBytes {
		return Result{}, &jobs.PermanentError{Code: ErrCodeSBOMTooLarge, Err: fmt.Errorf("the SBOM is larger than %d bytes", p.maxSBOMBytes)}
	}
	doc, err := dr.ParseDocument(ctx, bytes.NewReader(data))
	if err != nil {
		return Result{}, &jobs.PermanentError{Code: ErrCodeParse, Err: err}
	}
	stored := 0
	if !pp.IsEphemeral {
		if stored, err = p.storeSBOM(ctx, pp.Run, pp.Parser.Descriptor().ID, doc.SBOM, doc.Components); err != nil {
			return Result{}, err
		}
	}
	var vex vexOutcome
	if n := len(doc.VEXStatements()); n > 0 {
		if pp.IsEphemeral { // a pull request's SBOM never decides the baseline's findings (D10, docs/51 step 1.2)
			vex.skipped = n
		} else if vex, err = p.applyVEXStatements(ctx, pp.Run, pp.Parser.Descriptor().ID, doc.VEXStatements()); err != nil {
			p.logger.Warn("applying VEX statements from SBOM with findings run", "run", pp.Run.ID, "err", err)
		}
	}
	// The findings go through the ordinary path, which reads them from the parser, not from the stream.
	pp.IsSBOM = false
	// One family for what the document states, also when it states nothing now, so a rescan closes what it stated before.
	pp.ScannerOverride = firstNonEmpty(pp.ScannerOverride, doc.Family())
	pp.Parser = documentFindings{ParserContract: pp.Parser, doc: doc}
	pp.Open = func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("")), nil }
	res, err := p.Process(ctx, pp)
	res.Components = stored
	res.Stats.VEXApplied += vex.applied
	res.Stats.VEXSkipped += vex.skipped
	return res, err
}

// documentFindings is the parser of a document already read: it yields the findings of the document and ignores the stream.
type documentFindings struct {
	integrations.ParserContract
	doc *sbom.Document
}

func (d documentFindings) Parse(_ context.Context, _ io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		for _, f := range d.doc.Findings(pc) {
			if !yield(f, nil) {
				return
			}
		}
	}
}

// saveSBOM stores the component inventory and dependency graph of an SBOM report. SBOM documents are
// decoded whole (D15), under a size cap.
func (p *Processor) saveSBOM(ctx context.Context, run *domain.IngestRun, parserID string, reader sbomReader, open StreamSource) (int, vexOutcome, error) {
	rc, err := open(ctx)
	if err != nil {
		return 0, vexOutcome{}, p.openError(err)
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(scrubNUL(io.LimitReader(rc, p.maxSBOMBytes+1)))
	if err != nil {
		return 0, vexOutcome{}, err
	}
	if int64(len(data)) > p.maxSBOMBytes {
		return 0, vexOutcome{}, &jobs.PermanentError{Code: ErrCodeSBOMTooLarge, Err: fmt.Errorf("the SBOM is larger than %d bytes", p.maxSBOMBytes)}
	}
	var sbomDoc *domain.SBOM
	var components []domain.SBOMComponent
	var vexStmts []sbom.VEXStatement

	if rr, ok := reader.(interface {
		ParseSBOMResult(ctx context.Context, r io.Reader) (*sbom.Result, error)
	}); ok {
		res, err := rr.ParseSBOMResult(ctx, bytes.NewReader(data))
		if err != nil {
			return 0, vexOutcome{}, &jobs.PermanentError{Code: ErrCodeParse, Err: err}
		}
		sbomDoc, components = res.SBOM, res.Components
		vexStmts = res.VEXStatements
	} else {
		var err error
		sbomDoc, components, _, err = reader.ParseSBOM(ctx, bytes.NewReader(data))
		if err != nil {
			return 0, vexOutcome{}, &jobs.PermanentError{Code: ErrCodeParse, Err: err}
		}
	}
	count := 0
	// A document with VEX statements and no component is a VEX document, whatever its format (an OpenVEX file, a CycloneDX
	// VEX BOM): it is not the asset's inventory, so it must not become the newest SBOM with zero components (docs/51 1.2).
	isVEXOnly := len(components) == 0 && len(vexStmts) > 0
	if !isVEXOnly {
		var err error
		count, err = p.storeSBOM(ctx, run, parserID, sbomDoc, components)
		if err != nil {
			return 0, vexOutcome{}, err
		}
	}
	var vex vexOutcome
	if len(vexStmts) > 0 {
		var err error
		if vex, err = p.applyVEXStatements(ctx, run, parserID, vexStmts); err != nil {
			return count, vex, fmt.Errorf("applying VEX statements from SBOM run: %w", err)
		}
	}
	return count, vex, nil
}

// vexOutcome counts what the VEX statements of one SBOM did.
type vexOutcome struct{ applied, skipped int }

// applyVEXStatements decides findings from the VEX statements inside an SBOM, under the rules of /api/v1/vex (docs/51 step 1.2):
// only when the uploader may decide (the triager role or higher; never an ingest or CI token), only the findings of the uploaded
// asset, never over a person's later decision, and never over a person's decision at all when the statement carries no time.
// A finding whose state changes is scored again, as a triage action does.
func (p *Processor) applyVEXStatements(ctx context.Context, run *domain.IngestRun, parserID string, stmts []sbom.VEXStatement) (vexOutcome, error) {
	var out vexOutcome
	if run.Context.VEXDecider == "" {
		out.skipped = len(stmts)
		p.logger.Info("VEX statements in an SBOM not applied: the uploader may not decide findings", "run", run.ID, "statements", len(stmts))
		return out, nil
	}
	m, ok := p.store.(interface {
		FindFindingsForVEX(ctx context.Context, tenantID uuid.UUID, vulnIDs, purlBases []string, appID *uuid.UUID) ([]*domain.Finding, error)
	})
	if !ok {
		out.skipped = len(stmts)
		return out, nil
	}
	cleanParser := parserFamily(strings.TrimPrefix(parserID, "cluster:sbom-"))
	actor := "vex:" + cleanParser + " (" + run.Context.VEXDecider + ")"

	// Sort oldest first so that when multiple statements target the same finding, the latest statement wins (D47).
	sorted := append([]sbom.VEXStatement(nil), stmts...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Timestamp.Before(sorted[j].Timestamp) })

	// Only the latest statement about a finding is applied (D277): an older one could put the finding in a state that the
	// later one cannot change, and so win over it.
	type decision struct {
		f  *domain.Finding
		st sbom.VEXStatement
	}
	last := map[uuid.UUID]*decision{}
	var decisions []*decision
	for _, st := range sorted {
		if st.VulnerabilityID == "" || st.Status == "" {
			out.skipped++
			continue
		}
		switch st.Status {
		case domain.StateNotAffected, domain.StateAffected, domain.StateFixed, domain.StateUnderInvestigation:
		default:
			out.skipped++
			continue
		}
		vulnIDs := []string{st.VulnerabilityID}
		vulnIDs = append(vulnIDs, st.Aliases...)
		var bases []string
		if st.PurlBase != "" {
			bases = append(bases, st.PurlBase)
		}
		if st.Purl != "" {
			if _, base, err := normalize.CanonicalPURL(st.Purl); err == nil && base != "" {
				bases = append(bases, base)
			}
		}
		// Require a package identifier so a whole-product statement without package PURLs cannot mutate unrelated findings (D47).
		if len(bases) == 0 {
			out.skipped++
			continue
		}
		var appID *uuid.UUID
		if run.ApplicationID != domain.NilID {
			appID = &run.ApplicationID
		}
		cands, err := m.FindFindingsForVEX(ctx, run.TenantID, vulnIDs, bases, appID)
		if err != nil {
			return out, err
		}
		for _, f := range cands {
			// The statement is about what was uploaded: the asset's and track's findings, not every asset or branch
			// of the application (with the Unassigned application that would be every unrelated asset; docs/51 step 1.2, H18).
			if f.AssetID != run.AssetID || f.Track != run.Track {
				continue
			}
			if st.Purl != "" {
				if f.Location.Package == nil {
					continue
				}
				targetVer := purlVersion(st.Purl)
				findingVer := purlVersion(f.Location.Package.Purl)
				if findingVer == "" {
					findingVer = f.Location.Package.InstalledVersion
				}
				if targetVer != "" && (findingVer == "" || targetVer != findingVer) {
					continue
				}
			}
			if d := last[f.ID]; d != nil {
				d.st = st
				continue
			}
			d := &decision{f: f, st: st}
			last[f.ID] = d
			decisions = append(decisions, d)
		}
	}
	for _, d := range decisions {
		f, st := d.f, d.st
		if f.State == st.Status && (st.Status != domain.StateNotAffected || f.Justification == st.Justification) {
			continue
		}
		if p.humanDecisionAfter(ctx, run.TenantID, f.ID, st.Timestamp) {
			out.skipped++
			continue
		}
		note := fmt.Sprintf("VEX (%s statement) applied from SBOM run %s", st.Status, run.ID)
		if st.Action != "" {
			note += ". Action: " + st.Action
		}
		patch := domain.TriageRequest{
			State:           st.Status,
			Justification:   st.Justification,
			ImpactStatement: st.Impact,
			Note:            note,
		}
		version := f.Version
		evs, terr := domain.ApplyTriage(f, patch, actor, time.Now().UTC())
		if terr != nil {
			out.skipped++
			p.logger.Info("VEX statement not applied to a finding", "run", run.ID, "finding", f.ID, "err", terr)
			continue
		}
		// A decision moves the score and the SLA, as a triage action does (query/triage.go).
		if sc := p.engine.scorer; sc != nil {
			if serr := sc.ScoreBatch(ctx, run.TenantID, f.ApplicationID, []*domain.Finding{f}); serr != nil {
				p.logger.Warn("scoring a finding decided by a VEX statement", "run", run.ID, "finding", f.ID, "err", serr)
			}
		}
		if uerr := p.store.UpdateFindingTriage(ctx, run.TenantID, f, version, evs); uerr != nil {
			out.skipped++
			p.logger.Warn("updating finding triage from VEX statement", "run", run.ID, "finding", f.ID, "err", uerr)
			continue
		}
		out.applied++
	}
	return out, nil
}

// humanDecisionAfter reports whether a human user decided about the finding after t,
// ensuring an older VEX document from CI never overwrites a newer manual triage (D47).
//
// A statement with no time of its own never overrides a person (docs/51 step 1.2): with a zero t, any decision by a person counts.
func (p *Processor) humanDecisionAfter(ctx context.Context, tenantID, findingID uuid.UUID, t time.Time) bool {
	eg, ok := p.store.(interface {
		GetFindingEvents(ctx context.Context, tenantID, findingID uuid.UUID) ([]*domain.FindingEvent, error)
	})
	if !ok {
		return false
	}
	evs, err := eg.GetFindingEvents(ctx, tenantID, findingID)
	if err != nil {
		// Fail closed: if we cannot verify prior human triage decisions, never let VEX overwrite the finding.
		p.logger.Warn("VEX statement skipped: could not read finding events", "finding", findingID, "err", err)
		return true
	}
	// Treat a future-dated VEX timestamp (beyond minor clock skew) as untrusted so it can never outrank a human decision.
	if t.After(time.Now().UTC().Add(5 * time.Minute)) {
		t = time.Time{}
	}
	for _, e := range evs {
		if strings.HasPrefix(e.Actor, "user:") && e.Type == "state_changed" && (t.IsZero() || e.At.After(t)) {
			return true
		}
	}
	return false
}

func purlVersion(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "@"); i >= 0 {
		return p[i+1:]
	}
	return ""
}

// storeSBOM stamps the document and its components with the run and stores them.
func (p *Processor) storeSBOM(ctx context.Context, run *domain.IngestRun, parserID string, sbomDoc *domain.SBOM, components []domain.SBOMComponent) (int, error) {
	if sbomDoc == nil {
		sbomDoc = &domain.SBOM{ID: domain.NewID(), Format: parserID, CreatedAt: time.Now().UTC()}
	}
	sbomDoc.TenantID, sbomDoc.AssetID, sbomDoc.IngestRunID, sbomDoc.ComponentCount = run.TenantID, run.AssetID, run.ID, len(components)
	sbomDoc.Track = run.Track
	for i := range components {
		if components[i].TenantID == domain.NilID {
			components[i].TenantID = run.TenantID
		}
		if components[i].SBOMID == domain.NilID {
			components[i].SBOMID = sbomDoc.ID
		}
	}
	if err := p.store.SaveSBOM(ctx, sbomDoc, components); err != nil {
		return 0, err
	}
	if p.analysis != nil {
		p.analysis.SBOMStored(ctx, run.TenantID, sbomDoc.ID)
	}
	return len(components), nil
}

// finishTimeout is how long recording the end of a run may take.
const finishTimeout = 10 * time.Second

// Finish records the final status of a run and its metrics.
func (p *Processor) Finish(ctx context.Context, run *domain.IngestRun, status domain.IngestRunStatus, reason string) {
	// Also when the job ran out of time or the client went away: a run without an end looks like one that still works.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	now := time.Now().UTC()
	run.Status, run.Error, run.FinishedAt = status, reason, &now
	if err := p.store.UpdateIngestRun(ctx, run); err != nil {
		p.logger.Error("recording the final status of an ingest run", "run", run.ID, "status", status, "err", err)
	}
	telemetry.RecordIngestRun(ctx, string(status))
	telemetry.RecordIngestOutcome(ctx, "created", run.Stats.Created)
	telemetry.RecordIngestOutcome(ctx, "updated", run.Stats.Updated)
	telemetry.RecordIngestOutcome(ctx, "untouched", run.Stats.Untouched)
	telemetry.RecordIngestOutcome(ctx, "reactivated", run.Stats.Reactivated)
	telemetry.RecordIngestOutcome(ctx, "closed", run.Stats.Closed)
}

// verifyAndSpoolUpload reads the object once, verifies its size and SHA-256 against what the client declared,
// and spools the verified bytes to a private temp file so parser detection and parsing read the exact same snapshot (D9, H13/H39).
func (p *Processor) verifyAndSpoolUpload(ctx context.Context, u *domain.Upload) (string, error) {
	rc, err := p.objects.Open(ctx, u.ObjectRef)
	if err != nil {
		return "", p.openError(err)
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "rampart-upload-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, tmp), io.LimitReader(rc, p.maxReport+1))
	if err != nil {
		return "", err
	}
	if n > p.maxReport {
		return "", &jobs.PermanentError{Code: ErrCodeReportTooLarge, Err: fmt.Errorf("the report is larger than %d bytes", p.maxReport)}
	}
	if n != u.SizeBytes {
		return "", &jobs.PermanentError{Code: ErrCodeSizeMismatch, Err: fmt.Errorf("declared %d bytes, stored %d", u.SizeBytes, n)}
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, u.SHA256) {
		return "", &jobs.PermanentError{Code: ErrCodeSHA256Mismatch, Err: errors.New("the stored report does not match the declared SHA-256")}
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	keep = true
	return tmpPath, nil
}

// HandleParse is the River worker body for a queued ingest run created by `complete` (D2).
// It is idempotent: a run that already reached a final status is left alone, so a retry after a crash
// in the last step does not repeat work.
//
// A server that stops while it reads a report cancels ctx, and the parser then fails. That says nothing about the report: another server
// reads it again (docs/16 D285).
func (p *Processor) HandleParse(ctx context.Context, args jobs.ParseJobArgs, attempt int) error {
	run, err := p.store.GetIngestRun(ctx, args.TenantID, args.IngestRunID)
	if err != nil {
		return err
	}
	switch run.Status {
	case domain.RunCompleted, domain.RunCompletedWithErrors, domain.RunFailed, domain.RunStale:
		return nil
	}
	// An attempt that fails puts the run back in the queue. One that is still being read has lost its server in the middle.
	if run.Status == domain.RunParsing || run.Status == domain.RunMerging {
		p.logger.Warn("a server ended while it read this report: it is read with every check now", "run", run.ID, "attempt", attempt)
		ctx = integrations.Careful(ctx)
	}
	err = p.processUploadedRun(ctx, run)
	if err == nil {
		return nil
	}
	var perm *jobs.PermanentError
	if errors.Is(ctx.Err(), context.Canceled) {
		err = fmt.Errorf("the server stopped while it read the report: %v", err) // not %w: the queue would take a permanent error out of it
	}
	switch {
	case errors.As(err, &perm):
		p.Finish(ctx, run, domain.RunFailed, perm.Code)
	case attempt >= jobs.ParseMaxAttempts:
		p.Finish(ctx, run, domain.RunFailed, ErrCodeRetriesExhausted)
		return &jobs.PermanentError{Code: ErrCodeRetriesExhausted, Err: err}
	default:
		p.logger.Warn("ingest run will be retried", "run", run.ID, "attempt", attempt, "err", err)
		run.Status = domain.RunQueued
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
		defer cancel()
		if uerr := p.store.UpdateIngestRun(ctx, run); uerr != nil {
			p.logger.Warn("putting an ingest run back in the queue", "run", run.ID, "err", uerr)
		}
	}
	return err
}

func (p *Processor) processUploadedRun(ctx context.Context, run *domain.IngestRun) error {
	if run.UploadID == nil {
		return &jobs.PermanentError{Code: ErrCodeParse, Err: errors.New("the run has no upload")}
	}
	u, err := p.store.GetUpload(ctx, run.TenantID, *run.UploadID)
	if err != nil {
		return err
	}
	run.Status = domain.RunParsing
	if err := p.store.UpdateIngestRun(ctx, run); err != nil {
		return err
	}
	spoolPath, err := p.verifyAndSpoolUpload(ctx, u) // D9, H13/H39: verify and pin bytes once before detection or merge
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(spoolPath) }()

	open := func(context.Context) (io.ReadCloser, error) { return os.Open(spoolPath) }
	parser, isSBOM, err := p.selectParser(ctx, u.TenantID, u.FormatHint, open)
	if err != nil {
		return err
	}
	policy, err := scopePolicy(ctx, p.store, CloseScope{TenantID: run.TenantID, ScanSourceID: run.ScanSourceID})
	if err != nil {
		return err
	}
	if limit := policy.ReportLimit(p.maxReport); u.SizeBytes > limit {
		return &jobs.PermanentError{Code: ErrCodeReportTooLarge, Err: fmt.Errorf("the report is %d bytes; the scan source accepts %d", u.SizeBytes, limit)}
	}
	if id := parser.Descriptor().ID; !policy.AcceptsFormat(id) {
		return &jobs.PermanentError{Code: ErrCodeFormatNotAccepted, Err: errors.New(notAcceptedDetail(policy, id))}
	}
	run.Status = domain.RunMerging
	_ = p.store.UpdateIngestRun(ctx, run)

	res, err := p.Process(ctx, ProcessParams{
		Run: run, Parser: parser, IsSBOM: isSBOM, ScanFinished: scanFinishedOf(u.Context),
		IsEphemeral: RunIsEphemeral(ctx, p.store, run), Open: open, // the same rule as the direct path (D173)
		// D80: the token's tightening options, stored on the upload when it was created (D22).
		NoClose: u.Options.NoClose, MinSeverity: u.Options.MinSeverity, ScannerOverride: u.Options.Scanner,
	})
	if err != nil {
		return err
	}
	run.Stats = res.Stats
	p.Finish(ctx, run, res.Status, res.Reason)
	return nil
}

// selectParser picks the parser from the declared format, or detects it from the first 64 KiB, over the built-in
// parsers and the tenant's parser packages (D98).
func (p *Processor) selectParser(ctx context.Context, tenantID uuid.UUID, hint string, open StreamSource) (integrations.ParserContract, bool, error) {
	parser := p.parsers.byName(ctx, tenantID, hint)
	if parser != nil {
		if rc, err := open(ctx); err == nil {
			head := make([]byte, 64<<10)
			n, _ := io.ReadFull(rc, head)
			_ = rc.Close()
			if actual, bad := p.parsers.formatMismatch(ctx, tenantID, parser, head[:n], "", ""); bad {
				return nil, false, &jobs.PermanentError{Code: ErrCodeFormatMismatch, Err: errors.New(mismatchDetail(parser, actual))}
			}
		}
	}
	if parser == nil {
		rc, err := open(ctx)
		if err != nil {
			return nil, false, p.openError(err)
		}
		head := make([]byte, 64<<10)
		n, _ := io.ReadFull(rc, head)
		_ = rc.Close()
		var score int
		parser, score = p.parsers.detect(ctx, tenantID, head[:n], "", "")
		if parser == nil || score < 40 {
			return nil, false, &jobs.PermanentError{Code: ErrCodeUnsupportedFormat, Err: errors.New("the report format is not recognised")}
		}
	}
	return parser, sbom.IsReader(parser), nil
}

// notAcceptedDetail says which reports the source takes, for the client or the run whose report it refused.
func notAcceptedDetail(policy *domain.IngestionPolicy, parserID string) string {
	return fmt.Sprintf("The scan source does not accept reports read by %q (accepted: %s).", parserID, strings.Join(policy.AcceptedFormats, ", "))
}

func scanFinishedOf(c domain.UploadContext) time.Time {
	if !c.ScanFinished.IsZero() && !c.ScanFinished.After(time.Now()) {
		return c.ScanFinished.UTC()
	}
	return time.Now().UTC()
}

// processEphemeral handles a run from an untracked ref (a pull request, a feature branch; D10). It parses and
// fingerprints the report against the baseline track, stores one result row per finding (new, existing) and
// one per baseline finding the run no longer has (fixed), and changes nothing in the inventory: no finding,
// occurrence, event or close. The CI gate reads these rows (D26). Stats: Created is new, Untouched is
// existing, Closed is fixed.
func (p *Processor) processEphemeral(ctx context.Context, pp ProcessParams, base baseline) (Result, error) {
	run := pp.Run
	parserID := pp.Parser.Descriptor().ID
	recs := &recordErrors{}
	parseCtx := domain.ParseContext{TenantID: run.TenantID, ScanSourceID: run.ScanSourceID, ScannerFamily: parserID, Track: run.Track, UploadContext: run.Context, RecordError: recs.add}
	var version toolVersion
	named := namedScanners(&parseCtx, &version)

	var stats domain.IngestStats
	var results []*domain.IngestRunResult
	seen := map[string]map[string]bool{} // family -> baseline finding keys present in this run
	type pending struct {
		family string
		rec    StagedRecord
	}
	var buf []pending
	flush := func() error {
		if len(buf) == 0 {
			return nil
		}
		keys := make([]string, 0, len(buf))
		for _, b := range buf {
			keys = append(keys, b.rec.FindingKey)
		}
		existing, err := p.store.GetFindingsByKeys(ctx, run.TenantID, keys)
		if err != nil {
			return err
		}
		var items []automation.Item // what is new, for the policies
		var added []*domain.IngestRunResult
		for _, b := range buf {
			ex, ok := existing[b.rec.FindingKey]
			if ok && ex.FindingKey != b.rec.FindingKey { // found through an old key (D50): the baseline finding is present
				seen[b.family][ex.FindingKey] = true
			}
			// Absent from the baseline track (D26). One that is absent and decided is not: the decision stands when the scan of
			// the merged change reports it again, so the gate of the pull request says the same.
			isNew := !ok || ex.Detection != domain.DetectionPresent && (ex.State == domain.StateFixed || ex.State.IsActive())
			if isNew {
				stats.Created++
				it := automation.Item{Trigger: automation.TriggerCreated, Finding: newFinding(CloseScope{TenantID: run.TenantID, ScanSourceID: run.ScanSourceID, ScannerFamily: b.family, AssetID: run.AssetID, Track: run.Track},
					run.ApplicationID, b.rec, b.rec.VulnID)}
				if ok { // it was fixed on the baseline: merging this reopens it
					it.Trigger, it.Reopened = automation.TriggerUpdated, true
					f := it.Finding
					f.ReopenedCount, f.FirstSeen, f.Tags, f.Owner, f.Codeowners, f.Team = ex.ReopenedCount+1, ex.FirstSeen, ex.Tags, ex.Owner, ex.Codeowners, ex.Team
				}
				items = append(items, it)
			} else {
				stats.Untouched++
			}
			added = append(added, &domain.IngestRunResult{
				TenantID: run.TenantID, IngestRunID: run.ID, FindingKey: b.rec.FindingKey, IsNew: isNew, Title: b.rec.Title,
				Severity: b.rec.Severity, Category: b.rec.Category, Location: b.rec.Location, CreatedAt: pp.ScanFinished,
			})
		}
		policies, accepted, err := p.engine.previewAutomation(ctx, p.store, run.TenantID, run.ApplicationID, items)
		if err != nil {
			return err
		}
		results = append(results, afterPolicies(added, items, policies, accepted)...)
		buf = buf[:0]
		return nil
	}

	rc, err := pp.Open(ctx)
	if err != nil {
		return Result{}, p.openError(err)
	}
	reader := bufio.NewReaderSize(scrubNUL(io.LimitReader(rc, p.maxReport+1)), 256<<10)
	var parseErr error
	for raw, perr := range pp.Parser.Parse(ctx, reader, parseCtx) {
		if perr != nil {
			parseErr = perr
			break
		}
		stats.Parsed++
		version.saw(firstNonEmpty(raw.ScannerFamily, parserFamily(parserID)), raw.ScannerVersion)
		if raw.Category == domain.CategorySecret {
			run.HoldsSecrets = true
		}
		family := firstNonEmpty(pp.ScannerOverride, raw.ScannerFamily, parserID)
		fp := normalize.ComputeFingerprint(normalize.FingerprintParams{
			TenantID: run.TenantID, AssetID: base.assetID, ApplicationID: run.ApplicationID, Track: base.track,
			Scope: normalize.ScopeAsset, Family: family, Category: raw.Category, RuleID: raw.RuleID, RawFinding: raw,
		})
		if seen[family] == nil {
			seen[family] = map[string]bool{}
		}
		if seen[family][fp.FindingKey] {
			continue // the same finding twice in one report counts once
		}
		seen[family][fp.FindingKey] = true
		// Below the minimum: not a result of the run, but seen, so the baseline's finding is not called fixed.
		if pp.MinSeverity.Valid() && raw.Severity.Rank() < pp.MinSeverity.Rank() {
			stats.SkippedMinSeverity++
			continue
		}
		redactFindingFields(&raw)
		buf = append(buf, pending{family, stagedRecord(raw, family, fp, pp.ScanFinished)})
		if len(buf) >= p.batchRows {
			if err := flush(); err != nil {
				_ = rc.Close()
				return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
			}
		}
	}
	_ = rc.Close()
	if parseErr != nil {
		return Result{Stats: stats}, &jobs.PermanentError{Code: ErrCodeParse, Err: parseErr}
	}
	run.ScannerVersion = firstNonEmpty(version.one(), run.ScannerVersion)
	if err := flush(); err != nil {
		return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
	}

	// Fixed: reported on the baseline track by the scanners of this run, and absent now.
	for _, family := range *named { // also the tools that found nothing (D226)
		if family = firstNonEmpty(pp.ScannerOverride, family); seen[family] == nil {
			seen[family] = map[string]bool{}
		}
	}
	if len(seen) == 0 {
		seen[firstNonEmpty(pp.ScannerOverride, parserFamily(parserID))] = map[string]bool{}
	}
	for family := range seen { // the tools of this run, so a gate can find it by the scanner it expects
		if err := p.store.RecordRunScope(ctx, &domain.IngestRunScope{
			IngestRunID: run.ID, TenantID: run.TenantID, ScanSourceID: run.ScanSourceID, ScannerFamily: family, AssetID: run.AssetID, Track: run.Track,
		}); err != nil {
			return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
		}
	}
	active, err := p.store.GetActiveScopeFindings(ctx, run.TenantID, base.assetID, base.track)
	if err != nil {
		return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
	}
	if recs.n == 0 {
		for _, f := range active {
			fam, inRun := seen[f.RuleScannerFamily]
			if !inRun || fam[f.FindingKey] {
				continue
			}
			stats.Closed++
			results = append(results, &domain.IngestRunResult{
				TenantID: run.TenantID, IngestRunID: run.ID, FindingKey: f.FindingKey, IsFixed: true, Title: f.Title,
				Severity: f.Severity, Category: f.Category, Location: f.Location, CreatedAt: pp.ScanFinished,
			})
		}
	}
	// Replacing, not appending: a retried job must not double the rows.
	if err := p.store.ReplaceRunResults(ctx, run.TenantID, run.ID, results); err != nil {
		return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
	}
	p.applyCodeowners(ctx, run)
	stats.RecordErrors = recs.n
	if err := p.saveRecordErrors(ctx, run, recs); err != nil {
		return Result{Stats: stats}, fmt.Errorf("%s: %w", ErrCodeMergeFailed, err)
	}
	status := domain.RunCompleted
	if recs.n > 0 {
		status = domain.RunCompletedWithErrors
	}
	return Result{Status: status, Stats: stats}, nil
}

// stagedRecord is what the merge and the policies read of a reported finding. The evidence is added by who stores it.
func stagedRecord(raw domain.RawFinding, family string, fp normalize.FingerprintResult, seenAt time.Time) StagedRecord {
	loc := raw.Location
	if loc.Package != nil && loc.Package.Purl != "" && loc.Package.PurlBase == "" {
		pkg := *loc.Package
		if _, base, err := normalize.CanonicalPURL(pkg.Purl); err == nil && base != "" {
			pkg.PurlBase = base
			loc.Package = &pkg
		}
	} else if loc.Package != nil && strings.HasPrefix(loc.Package.PurlBase, "pkg:") {
		if _, base, err := normalize.CanonicalPURL(loc.Package.PurlBase); err == nil && base != "" && base != loc.Package.PurlBase {
			pkg := *loc.Package
			pkg.PurlBase = base
			loc.Package = &pkg
		}
	}
	return StagedRecord{
		ScannerFamily: family, FindingKey: fp.FindingKey, LineageKey: fp.LineageKey, Category: raw.Category, RuleID: raw.RuleID, Title: raw.Title,
		Description: raw.Description, ToolSeverity: raw.ToolSeverity, Severity: raw.Severity, Location: loc, CWEs: raw.CWEs,
		VulnID: canonicalVulnID(raw), CVSSVector: raw.CVSSVector, SecretVerified: raw.SecretVerified,
		ContentHash: normalize.ComputeContentHash(raw.Title, raw.Description, raw.ToolSeverity, raw.CVSSVector, "", loc.PrimaryPath()),
		SeenAt:      seenAt,
	}
}

// namedScanners asks the parser for the family of each tool whose results the report holds, and gives the list it fills (D226). What is
// said there about the version of the tool goes to version (D286).
func namedScanners(pc *domain.ParseContext, version *toolVersion) *[]string {
	named := &[]string{}
	pc.Scanner = func(family, says string) {
		if family = strings.TrimSpace(family); family == "" {
			return
		}
		version.saw(family, strings.TrimSpace(says))
		if !slices.Contains(*named, family) {
			*named = append(*named, family)
		}
	}
	return named
}

// parserFamily is the scanner family a parser's findings carry when the report names none: the parser's name without the
// prefix of its id (`cluster:trivy` and `mapping:acme` give `trivy` and `acme`).
func parserFamily(parserID string) string {
	if i := strings.Index(parserID, ":"); i >= 0 {
		return parserID[i+1:]
	}
	return parserID
}

// toolVersion is the version of the tool that made a report, from what its parser says about each tool and each finding.
type toolVersion struct {
	seen, several bool
	value, family string
}

func (v *toolVersion) saw(family, version string) {
	if !v.seen {
		v.seen, v.value, v.family = true, version, family
	}
	v.several = v.several || family != v.family || version != "" && v.value != "" && version != v.value
	v.value = firstNonEmpty(v.value, version)
}

// one is empty when the report holds the results of several tools: a run has room for one version, and it would be told of all of them.
func (v *toolVersion) one() string {
	if v.several || len(v.value) > 100 {
		return ""
	}
	return v.value
}
