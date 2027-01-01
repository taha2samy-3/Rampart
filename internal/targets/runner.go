package targets

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"rampart/internal/clientip"
	"rampart/internal/objectstore"
	"rampart/internal/operator"
	"rampart/internal/schedule"
	"rampart/internal/scim"
	"rampart/internal/scoring"
	"rampart/internal/secrets"
	"rampart/internal/workflow"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"rampart/internal/analysis"
	"rampart/internal/analyzer/matcher"
	"rampart/internal/auth"
	"rampart/internal/collector"
	"rampart/internal/collector/kube"
	"rampart/internal/config"
	"rampart/internal/config/apply"
	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
	"rampart/internal/jobs"
	"rampart/internal/mcpserver"
	"rampart/internal/provenance"
	"rampart/internal/query"
	"rampart/internal/ratelimit"
	pkgregistry "rampart/internal/registry"
	regsweep "rampart/internal/registry/sweep"
	"rampart/internal/retention"
	"rampart/internal/store"
	"rampart/internal/telemetry"
	"rampart/internal/ui"
	"rampart/internal/version"

	"github.com/google/uuid"
)

// Runner manages the lifecycle of the selected target components (ADR 0004).
type Runner struct {
	cfg    *config.Config
	logger *slog.Logger
	ops    *telemetry.OpsServer

	// kubeEvents records a Kubernetes Event in the operator's namespace; nil outside a cluster. Whatever tenants are
	// told by a notification about the platform's own work (a feed sync) is also an Event there.
	kubeEvents func(ctx context.Context, eventType, reason, message string)
}

// NewRunner creates a new multi-target runner.
func NewRunner(cfg *config.Config, logger *slog.Logger) *Runner {
	ops := telemetry.NewOpsServer(cfg.Server.OpsAddr)
	return &Runner{
		cfg:    cfg,
		logger: logger,
		ops:    ops,
	}
}

// Run boots the target(s) specified in cfg.Target and manages graceful shutdown.
func (r *Runner) Run(ctx context.Context) error {
	r.logger.Info("starting rampart",
		"target", r.cfg.Target,
		"http_addr", r.cfg.Server.HTTPAddr,
		"ops_addr", r.cfg.Server.OpsAddr,
	)

	// What this process does (D243). "all" is everything. "worker" runs the queued jobs and nothing else: no HTTP routes, no
	// operator, no periodic loops, no first administrator. Every other process adds jobs, and runs them only when "worker" is
	// among its targets.
	targetList := r.cfg.Targets()
	isAll := contains(targetList, "all")
	runsJobs := isAll || contains(targetList, "worker")
	workerOnly := !isAll && !slices.ContainsFunc(targetList, func(t string) bool { return t != "worker" })
	if contains(targetList, "worker") && r.cfg.Database.URL == "" {
		return errors.New("the target worker needs database.url: the jobs are in PostgreSQL")
	}

	if err := r.verifyWasmModules(); err != nil {
		return err
	}

	// 1. Initialize Storage Layer (Postgres with RLS per D4, or in-memory fallback)
	var (
		storeBackend store.Store
		pgStore      *store.PostgresStore
	)

	var sysStore *store.PostgresStore
	if r.cfg.Database.URL != "" {
		// D4: migrations run as rampart_owner, never as the application role.
		migrateURL := firstNonEmpty(r.cfg.Database.MigrateURL, r.cfg.Database.DirectURL)
		switch {
		case r.cfg.Database.AutoMigrate && migrateURL != "":
			r.logger.Info("applying database migrations (D4)")
			if err := store.AutoMigrate(ctx, migrateURL); err != nil {
				return fmt.Errorf("database migration failed: %w", err)
			}
		case r.cfg.Database.AutoMigrate:
			r.logger.Warn("database.autoMigrate is on but database.migrateUrl is not set; assuming the schema is managed by `rampart migrate`")
		}

		// No silent fallback: a configured database that is unreachable is a startup
		// failure, not a reason to keep running on an in-memory store that loses data.
		var err error
		pgStore, err = store.ConnectPostgresPool(ctx, r.cfg.Database.URL, r.cfg.Database.MaxConns)
		if err != nil {
			return fmt.Errorf("connecting to postgres: %w", err)
		}
		defer pgStore.Close()
		storeBackend = pgStore
		r.logger.Info("connected to postgres (row-level security enforced)")

		if r.cfg.Database.SystemURL != "" {
			sysStore, err = store.ConnectPostgresPool(ctx, r.cfg.Database.SystemURL, r.cfg.Database.SystemMaxConns)
			if err != nil {
				return fmt.Errorf("connecting to postgres as rampart_system: %w", err)
			}
			defer sysStore.Close()
		}
	} else {
		r.logger.Warn("no database configured: running on the in-memory store, data is lost on restart")
		storeBackend = ingest.NewMemoryStore()
	}

	// OpenTelemetry (D6): real /metrics always, traces and OTLP export when telemetry.otlpEndpoint is set.
	tel, err := telemetry.Setup(ctx, telemetry.Config{Version: version.Version, Target: r.cfg.Target, OTLPEndpoint: r.cfg.Telemetry.OTLPEndpoint})
	if err != nil {
		return fmt.Errorf("setting up telemetry: %w", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tel.Shutdown(shutCtx)
	}()
	// 2. Initialize Ops server in background (:9090) with DB readiness probe
	if pgStore != nil {
		r.ops = telemetry.NewOpsServer(r.cfg.Server.OpsAddr, func(c context.Context) error {
			return pgStore.Pool().Ping(c)
		})
	}

	r.ops.SetMetricsHandler(tel.MetricsHandler())

	errOpsChan := make(chan error, 1)
	errOperatorChan := make(chan error, 1)
	go func() {
		if err := r.ops.Start(); err != nil && err != http.ErrServerClosed {
			errOpsChan <- fmt.Errorf("ops server error: %w", err)
		}
	}()

	// 3. Tenancy and authentication (D8, D3)
	defaultTenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	var systemBackend store.Store // stays a true nil interface when there is no system pool
	if sysStore != nil {
		systemBackend = sysStore
	}
	authn := auth.NewAuthenticatorWithStore(storeBackend)
	if !workerOnly {
		if err := r.ensureDefaultTenant(ctx, storeBackend, systemBackend, defaultTenantID); err != nil {
			return err
		}
		if err := r.bootstrapLocalAdmin(ctx, storeBackend); err != nil {
			return err
		}
		if err := r.bootstrapAdminToken(ctx, authn, storeBackend, defaultTenantID, pgStore != nil); err != nil {
			return err
		}
		// 3b. The operator (D1, D3): only in-cluster or with an explicit kubeconfig.
		if err := r.startOperator(ctx, storeBackend, sysStore, errOperatorChan); err != nil {
			return err
		}
	}

	// 5. Initialize HTTP multiplexer for server.http.addr (:8080)
	mux := http.NewServeMux()

	isWebUI := isAll || contains(targetList, "web-ui")
	if !isWebUI {
		mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"product":"rampart","target":"%s","status":"running"}`, r.cfg.Target)
		})
	}

	feeds := enrich.NewFeedStore()
	// Nothing is compiled in: a parser reaches this process as a ClusterParser or ClusterSBOMParser through the control plane,
	// or, with no control plane (Compose, one binary), from the manifests in RAMPART_PARSERS_DIR. A manifest that cannot be
	// installed is said here, once, with the file.
	registry := integrations.NewRegistry()
	if dir := os.Getenv(integrations.ParsersDirEnv); dir != "" {
		n, err := integrations.LoadManifestDir(registry, dir)
		if err != nil {
			r.logger.Error("some parser manifests were not installed", "dir", dir, "error", err)
		}
		r.logger.Info("parsers installed from a directory", "dir", dir, "count", n)
	}

	// One processor serves direct uploads and the River parse worker (D2).
	objects, err := r.buildObjectStore(ctx)
	if err != nil {
		return err
	}
	if contains(targetList, "worker") && objects == nil {
		return errors.New("the target worker needs object storage: the reports that it reads are there")
	}
	processor := ingest.NewProcessor(storeBackend, registry, objects, r.logger)
	processor.SetLimits(r.cfg.Ingest.BatchRows, r.cfg.Ingest.MaxReportBytes)
	// Every finding is stored with its score, band and SLA (docs/16 D28, D40), from the threat intelligence the feed
	// sync keeps in the global vulnerability table.
	var intel scoring.Intel
	if pgStore != nil {
		intel = enrich.NewFeedSyncer(pgStore.Pool())
	}
	scorer := scoring.New(storeBackend, intel, scoring.NewDBPolicy(storeBackend)) // the tenant's SLAPolicy, else the built-in one
	processor.SetScorer(scorer)

	// Ingest & In-App notifications routing to connectors (D25, D45, D69, Milestone 3.1)
	allowlist, _ := r.cfg.Connectors.SSRFAllowlist.ToPlatformSSRFAllowlist()
	var secretResolver connectors.SecretResolver
	if sysStore != nil {
		secretResolver = sysStore
	} else if pgStore != nil {
		secretResolver = pgStore
	}
	if secretResolver != nil {
		if key, kerr := readSecretFile(r.cfg.Auth.Session.KeyFile); kerr == nil {
			if cipher, cerr := secrets.NewCipher(key); cerr == nil {
				secretResolver = connectors.NewDecryptingSecretResolver(secretResolver, cipher)
			}
		}
	}
	safeClient := connectors.NewSafeClientWithConfig(connectors.SafeClientConfig{
		Allowlist:     allowlist,
		AllowLoopback: allowlist != nil && allowlist.AllowLoopback,
	})
	notifRouter := connectors.NewNotificationRouterWithConfig(storeBackend, secretResolver, safeClient, connectors.RouterConfig{
		PublicURL: r.cfg.Server.PublicURL,
	})
	processor.SetNotificationRouter(notifRouter)
	scorer.SetNotificationRouter(notifRouter)
	scorer.SetBreachHook(processor.OnBreach) // the automation policies with the trigger finding.sla_breached (D230)

	// Issue tracking for critical findings (D66, D70): the merge reserves the ticket, the sweeper below opens it.
	trackerResolver := connectors.NewDefaultTrackerResolver(storeBackend, secretResolver, safeClient, r.cfg.Server.PublicURL)
	// docs/51 step 1.4: the resolver keeps one gRPC connection per external tracker; they are closed at shutdown.
	defer func() {
		if err := trackerResolver.Close(); err != nil {
			r.logger.Warn("tickets: closing the external tracker connections failed", "error", err)
		}
	}()

	var queue jobs.JobQueue = jobs.NewInMemJobQueue()
	stopJobs := func() {}
	// Notifications are one job per connector and message (docs/23 K4, D97): the worker resolves the connector and
	// its secrets when it sends.
	notifyWorker := &jobs.NotifyDeliveryWorker{Reason: connectors.SendReason, Handle: func(ctx context.Context, a jobs.NotifyDeliveryArgs) error {
		var msg connectors.NotificationMessage
		if err := json.Unmarshal(a.Message, &msg); err != nil {
			return &jobs.PermanentError{Code: "bad_message", Err: err}
		}
		err := notifRouter.Deliver(ctx, a.TenantID, a.Connector, msg)
		if errors.Is(err, connectors.ErrConnectorGone) {
			r.logger.Info("notification dropped: the connector is gone", "tenant", a.TenantID, "connector", a.Connector)
			return nil
		}
		return err
	}}
	// Analyzers on SBOMs (docs/16 D143): the worker that runs one analysis, and the service that queues them.
	analysisWorker := &jobs.AnalyzeSBOMWorker{}
	var analysisSvc *analysis.Service
	var scheduled []string // the tasks this process repeats (D261)
	if pgStore != nil {
		directURL := firstNonEmpty(r.cfg.Database.DirectURL, r.cfg.Database.URL)
		queueOpts := []jobs.Option{jobs.StopTimeout(r.cfg.Jobs.StopTimeout), jobs.ParallelReports(r.cfg.Jobs.ParallelReports)}
		if !runsJobs {
			queueOpts = append(queueOpts, jobs.InsertOnly())
		}
		riverQ, err := jobs.NewRiverQueue(ctx, pgStore.Pool(), directURL, jobs.NewWorkersWithAnalysis(processor.HandleParse, analysisWorker, notifyWorker), queueOpts...)
		if err != nil {
			return fmt.Errorf("initializing river job queue: %w", err)
		}
		if r.cfg.Analysis.Enabled {
			cmp, _ := matcher.ParseComparison(r.cfg.Analysis.VersionComparison) // validated with the configuration
			acfg := analysis.Config{MaxAge: r.cfg.Analysis.MaxAge, MaxInFlight: r.cfg.Analysis.MaxInFlight, ManualCooldown: r.cfg.Analysis.ManualCooldown, VersionComparison: cmp}
			analysisSvc = analysis.New(pgStore, processor, riverQ, pgStore, acfg, r.logger)
			analysisWorker.Handle = analysisSvc.Run
			processor.SetAnalysisTrigger(analysisSvc)
			// The sweep reads the SBOMs and analyzers of every tenant, which row-level security allows only the system role.
			if workerOnly {
				r.logger.Debug("analysis: the scheduled sweep runs in the other processes")
			} else if sysStore != nil {
				go analysis.RunSweeper(ctx, analysis.New(sysStore, processor, riverQ, pgStore, acfg, r.logger), sysStore.Pool(), analysis.SweepInterval, r.logger)
				scheduled = append(scheduled, schedule.Analyses)
			} else {
				r.logger.Warn("analysis: the scheduled sweep needs the system database role (database.systemUrl); SBOMs are analysed when uploaded or asked for, not on a schedule")
			}
		} else {
			r.logger.Info("analysis is switched off (analysis.enabled): analyzers are listed and can be tested, and nothing runs them")
		}
		if err := riverQ.Start(ctx); err != nil {
			return fmt.Errorf("starting river job queue: %w", err)
		}
		// Running jobs may finish; what is not done in time is given back to the queue. The jobs need the database and the
		// tracker connections, so this comes before those are closed.
		stopJobs = sync.OnceFunc(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), r.cfg.Jobs.StopTimeout+5*time.Second)
			defer cancel()
			if err := riverQ.Stop(stopCtx); err != nil {
				r.logger.Warn("some jobs were still running at the end; they are started again elsewhere", "err", err)
			}
		})
		defer stopJobs()
		queue = riverQ
		notifRouter.SetDeliveryQueue(riverQ)
		if runsJobs {
			r.logger.Info("job queue: this process runs jobs", "parallel_reports", r.cfg.Jobs.ParallelReports)
		} else {
			r.logger.Warn("job queue: this process adds jobs and runs none; a process with the target worker must run them")
		}
		// How much work there is: for an autoscaler as JSON, for Prometheus as rampart_jobs (D243).
		r.ops.Handle("GET /backlog", jobs.BacklogHandler(riverQ.Backlog))
		stopObserving, err := telemetry.ObserveJobs(func(c context.Context) ([]telemetry.JobCount, error) {
			b, err := riverQ.Backlog(c)
			return b.JobCounts(), err
		})
		if err != nil {
			return fmt.Errorf("setting up the metric of the job queue: %w", err)
		}
		defer stopObserving()
	}
	if workerOnly {
		return r.serve(ctx, nil, pgStore, stopJobs, errOperatorChan, errOpsChan)
	}

	// D4: declarative configuration (tenants, namespaces, sources) is written by rampart_system.
	configBackend := storeBackend
	if systemBackend != nil {
		configBackend = systemBackend
	}
	r.autoApplyDefaultResources(ctx, configBackend)

	gw := ingest.NewGatewayWithDeps(queue, storeBackend, registry, feeds)
	gw.SetAuthenticator(authn)
	gw.SetPublicURL(r.cfg.Server.PublicURL)
	gw.SetLimits(r.cfg.Ingest.MaxReportBytes, r.cfg.Ingest.BatchRows)
	gw.SetUploadsPerHour(r.cfg.Limits.IngestPerHour)
	if objects != nil {
		gw.SetObjectStore(objects)
	}
	gw.UseProcessor(processor)
	gw.SetRawBucket(r.cfg.ObjectStorage.BucketRaw)
	// ReportIngest (A3, D177): the reports a resource names in the raw bucket become runs, every 30 seconds, one
	// replica at a time. It reads every tenant's resources, so it needs the system role, and it reads objects.
	switch {
	case sysStore != nil && objects != nil:
		go ingest.RunReportIngestLoop(ctx, gw, sysStore, sysStore.Pool(), 30*time.Second, r.logger)
		scheduled = append(scheduled, schedule.ReportIngest)
	case sysStore == nil:
		r.logger.Warn("report ingest: ReportIngest needs the system database role (database.systemUrl); no run is started from one")
	default:
		r.logger.Warn("report ingest: ReportIngest needs object storage; no run is started from one")
	}

	if isAll || contains(targetList, "collector") {
		started, err := r.startCollector(ctx, gw, sysStore, objects != nil)
		if err != nil {
			return err
		}
		if started {
			scheduled = append(scheduled, schedule.ClusterReports)
		}
	} else {
		scheduled = append(scheduled, schedule.ClusterReports) // a process with the target collector may run it
	}

	queryAPI := query.NewAPIWithAuth(storeBackend, feeds, authn)
	if rq, ok := queue.(*jobs.RiverQueue); ok {
		queryAPI.SetJobRetry(rq.RetryJobTx)
	}
	queryAPI.SetSSRFAllowlist(allowlist) // the connector dry-run validation applies the same scoped allowlist (D77, D82)
	queryAPI.SetGateway(gw)
	queryAPI.SetPublicURL(r.cfg.Server.PublicURL)
	queryAPI.SetTrackerOpener(trackerResolver)
	queryAPI.SetPlatformLimits(query.PlatformLimits{
		UploadsPerHour: int64(r.cfg.Limits.IngestPerHour), ReportBytes: r.cfg.Ingest.MaxReportBytes, RequestsPerSecond: r.cfg.Limits.APIPerSecond,
	})
	queryAPI.SetRetention(query.RetentionConfig{Enabled: r.cfg.Retention.Enabled, Policy: r.cfg.Retention.RetentionPolicy})
	if f := r.cfg.Provenance.TrustedRootsFile; f != "" {
		v, err := loadProvenanceVerifier(f)
		if err != nil {
			return err
		}
		queryAPI.SetProvenanceVerifier(v)
		r.logger.Info("build provenance: verifying SLSA provenance", "issuers", strings.Join(v.Issuers(), ", "))
	} else {
		r.logger.Info("build provenance: no trusted roots (provenance.trustedRootsFile), so uploads are refused with 503")
	}
	queryAPI.SetScorer(scorer)
	queryAPI.SetNotificationRouter(notifRouter)
	queryAPI.SetAnalysisLimits(r.cfg.Analysis.MaxInFlight, r.cfg.Analysis.ManualCooldown)
	if analysisSvc != nil {
		queryAPI.SetAnalysisDispatcher(analysisSvc)
	}

	// The ticket sweeper reads the pending tickets of every tenant, which row-level security allows only the system
	// role. Without it the application role would see no rows at all and every ticket would wait for ever, so it is
	// not started, and the log says why. The advisory lock the sweeper takes needs the system pool as well: without
	// one, two replicas could open the same ticket.
	if pgStore != nil {
		if sysStore != nil {
			// A ticket that a person closes as "won't do" asks for an acceptance, which follows the tenant's approval (D27, D287).
			acceptances := workflow.New(sysStore)
			acceptances.SetScorer(scorer)
			acceptances.SetNotificationRouter(notifRouter)
			go connectors.RunTicketSweeper(ctx, sysStore, trackerResolver, acceptances, sysStore.Pool(), time.Minute, r.logger)
			scheduled = append(scheduled, schedule.Tickets)
			stopObserving, err := telemetry.ObserveTickets(sysStore.TicketBacklog)
			if err != nil {
				return fmt.Errorf("setting up the metric of the tickets: %w", err)
			}
			defer stopObserving()
		} else {
			r.logger.Warn("tickets: the ticket sweeper needs the system database role (database.systemUrl); critical findings are reserved but no ticket will be opened")
		}
	}
	// Package registries (docs/54 W2, D175): the latest version of every package of the current SBOMs, asked of the
	// registries each tenant declares, in this process, through the SSRF-guarded client scoped to the tenant. It
	// reads every tenant's packages, so it needs the system role; a tenant that declares no registry is asked about
	// nothing.
	if sysStore != nil {
		regSweeper := &regsweep.Sweeper{Store: sysStore, Secrets: secretResolver, Resolver: pkgregistry.NewResolver(), Log: r.logger,
			Client: func(tenantID uuid.UUID) *http.Client {
				return safeClient.HTTPClient(tenantID, domain.ConnectorTypePackageRegistry)
			}}
		go regsweep.Run(ctx, regSweeper, sysStore.Pool(), regsweep.Interval)
		scheduled = append(scheduled, schedule.PackageVersions)
	} else {
		r.logger.Warn("package registries: the latest-version sweep needs the system database role (database.systemUrl); latest versions are not looked up")
	}
	// Live updates (D91): every replica polls live_event once for all its streams. It reads across tenants, so it
	// needs the system role; without it /api/v1/stream answers 503 and the UI polls.
	if sysStore != nil {
		hub := query.NewLiveHub(sysStore, r.logger)
		queryAPI.SetLiveHub(hub)
		go hub.Run(ctx)
		// The platform cap on manual analyses counts every tenant, which only the system role can see (docs/51 step 2.1).
		queryAPI.SetInFlightCounter(sysStore)
	}
	// KEV and EPSS come from the global vulnerability table, which the feed sync fills (D19).
	// docs/51 step 1.5: page views read the table only; the "Refresh" button fetches live (triager, single flight,
	// cooldown) and stores the result as the system role, which may write the global table. Without database.systemUrl
	// the live result is shown but not stored. The live NVD call uses the scheduled sync's key (feeds.nvdApiKeyFile).
	if pgStore != nil {
		var livePool *pgxpool.Pool
		if sysStore != nil {
			livePool = sysStore.Pool()
		} else {
			r.logger.Warn("vulnerability refresh: database.systemUrl is not set, so a live advisory is shown but not stored")
		}
		liveNVDKey := ""
		if r.cfg.Feeds.NVDAPIKeyFile != "" {
			if key, kerr := readSecretFile(r.cfg.Feeds.NVDAPIKeyFile); kerr == nil {
				liveNVDKey = strings.TrimSpace(string(key))
			} else {
				r.logger.Warn("feeds.nvdApiKeyFile could not be read; the vulnerability refresh calls NVD at the keyless rate", "err", kerr)
			}
		}
		live := enrich.NewLiveAdvisory(enrich.NewFeedSyncer(pgStore.Pool()), livePool, liveNVDKey, r.logger)
		if sysStore != nil {
			live.SetMirror(sysStore.GetClusterFeedMirror)
		} else {
			live.SetMirror(pgStore.GetClusterFeedMirror)
		}
		queryAPI.SetIntelSource(live)
	}
	// Findings whose SLA has run out are marked every 15 minutes (docs/06 section 4).
	{
		sys := store.Store(storeBackend)
		var sysPool *pgxpool.Pool
		if sysStore != nil {
			sys, sysPool = sysStore, sysStore.Pool()
		}
		go scoring.RunSweeper(ctx, scorer, sys, sysPool, 15*time.Minute, r.logger)
		scheduled = append(scheduled, schedule.Deadlines)
	}
	// Risk acceptances that run out are ended as their onExpiry says (docs/16 D39). Every 15 minutes is plenty:
	// an acceptance is measured in days.
	{
		sys := store.Store(storeBackend)
		var sysPool *pgxpool.Pool
		if sysStore != nil {
			sys, sysPool = sysStore, sysStore.Pool()
		}
		expiry := workflow.New(storeBackend)
		expiry.SetScorer(scorer)
		expiry.SetNotificationRouter(notifRouter)
		go workflow.RunExpirySweeper(ctx, expiry, sys, sysPool, 15*time.Minute, r.logger)
		// An exception that is applied, changed or deleted takes effect within half a minute (D231).
		go workflow.RunExceptionSync(ctx, expiry, sys, sysPool, 30*time.Second, r.logger)
		// So does a DedupPolicy, and a person's decision about a finding that stands for others (D237).
		go workflow.RunCrossToolSync(ctx, expiry, sys, sysPool, 30*time.Second, r.logger)
		scheduled = append(scheduled, schedule.Acceptances, schedule.Exceptions, schedule.Dedup)
		// The reports that a ScheduledReport asks for, within a minute of their time (D241).
		if rst, ok := storeBackend.(workflow.ReportStore); ok {
			go workflow.RunReports(ctx, workflow.NewReports(rst, notifRouter, scorer, queryAPI, r.cfg.Server.PublicURL, r.logger), sys, sysPool, time.Minute, r.logger)
			scheduled = append(scheduled, schedule.Reports)
		}
	}
	// Retention (docs/16 D53): expired tenant data every interval, and, when this process holds the owner URL
	// (the all-in-one target), the monthly event and audit partitions too. Without it, the Helm CronJob
	// `rampart maintenance` does the partitions.
	// With retention off, the same loop still creates partitions and deletes nothing.
	if pgStore != nil {
		if sysStore == nil {
			r.logger.Warn("retention needs database.systemUrl to list tenants; retention is off")
		} else {
			policy, interval := r.cfg.Retention.RetentionPolicy, r.cfg.Retention.Interval
			if !r.cfg.Retention.Enabled {
				interval = 6 * time.Hour
			}
			var owner *pgxpool.Pool
			if r.cfg.Database.MigrateURL != "" {
				if owner, err = pgxpool.New(ctx, r.cfg.Database.MigrateURL); err != nil {
					return fmt.Errorf("connecting to postgres as rampart_owner for retention: %w", err)
				}
				defer owner.Close()
			}
			sweeper := retention.New(pgStore, sysStore.ListTenantIDs, objects, owner, policy, r.logger)
			if !r.cfg.Retention.Enabled {
				sweeper.Off()
			}
			go retention.Run(ctx, sweeper, sysStore.Pool(), interval)
			// One compliance reading per framework per day, kept for audits (D102). It runs whether retention is on
			// or not: the readings are evidence, kept 400 days by housekeeping (D99).
			go queryAPI.RunComplianceSnapshots(ctx, sysStore.ListTenantIDs, sysStore.Pool(), 6*time.Hour, r.logger)
			scheduled = append(scheduled, schedule.Retention, schedule.Compliance)
			r.logger.Info("retention started", "enabled", r.cfg.Retention.Enabled, "interval", interval, "policy", policy, "partitions", owner != nil)
		}
	}
	if r.cfg.Feeds.Enabled {
		if sysStore == nil {
			r.logger.Warn("feeds.enabled needs database.systemUrl (the global tables are written by rampart_system); feed sync is off")
		} else {
			fc := enrich.FeedConfig{
				KEVURL: r.cfg.Feeds.KEVURL, EPSSURL: r.cfg.Feeds.EPSSURL, OSVBaseURL: r.cfg.Feeds.OSVBaseURL,
				OSVEcosystems: r.cfg.Feeds.OSVEcosystems, Interval: r.cfg.Feeds.Interval,
				NVDURL: r.cfg.Feeds.NVDURL, NVDDisabled: r.cfg.Feeds.NVDDisabled,
				AwaitMirror: r.cfg.Feeds.WaitForResource,
				Mirror:      sysStore.GetClusterFeedMirror, // the ClusterFeedMirror resource, read every round (D86)
			}
			if r.cfg.Feeds.NVDAPIKeyFile != "" { // the key is a file, like every other secret (D34)
				if key, kerr := readSecretFile(r.cfg.Feeds.NVDAPIKeyFile); kerr == nil {
					fc.NVDAPIKey = strings.TrimSpace(string(key))
				} else {
					r.logger.Warn("feeds.nvdApiKeyFile could not be read; NVD is synced at the keyless rate", "err", kerr)
				}
			}
			fc.OnRound = func(c context.Context, rs []enrich.FeedResult) {
				enrich.RecordRound(c, sysStore.Pool(), r.cfg.Feeds.Interval, rs, r.logger)
				r.announceFeedRound(c, sysStore, notifRouter, rs)
			}
			fc.OnSynced = func(c context.Context) {
				// New aliases first: a finding keyed by a GHSA id moves to its CVE's key, then everything is re-scored (D50).
				ingest.RekeyAll(c, sysStore, sysStore.ListTenantIDs, r.logger)
				scoring.RescoreAll(c, scorer, sysStore, r.logger)
			}
			go enrich.RunScheduler(ctx, sysStore.Pool(), fc, r.logger)
			scheduled = append(scheduled, schedule.Feeds)
			queryAPI.SetFeedSyncer(enrich.NewOnDemand(ctx, sysStore.Pool(), fc, r.logger)) // the sync buttons run as the system role, like the scheduler
			r.logger.Info("feed sync started", "interval", r.cfg.Feeds.Interval, "osv_ecosystems", r.cfg.Feeds.OSVEcosystems)
		}
	}
	if sysStore != nil {
		if err := schedule.Keep(ctx, sysStore.Pool(), scheduled); err != nil {
			r.logger.Warn("the scheduled tasks that are switched off are still listed", "err", err)
		}
	}
	// Cursors are signed with a key derived from the session key, which every replica shares, so a cursor
	// issued by one replica is valid on another. Without a session key each process signs with its own.
	if key, kerr := readSecretFile(r.cfg.Auth.Session.KeyFile); kerr == nil && len(key) > 0 {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("rampart/query-cursor/v1"))
		queryAPI.SetCursorKey(mac.Sum(nil))
	}

	if isAll || contains(targetList, "ingest-gateway") {
		r.logger.Info("mounting ingest-gateway routes on /ingest/v1 and /hooks")
		gw.RegisterRoutes(mux)
		// Public callbacks live under /hooks on the write path (docs/04, 11, 15; D78), addressed by the id of the tracker (D287).
		if pgStore != nil {
			mux.Handle("POST /hooks/tracker/{id}", connectors.NewTrackerWebhook(pgStore, trackerResolver, r.cfg.Limits.WebhookPerMinute, r.logger))
		}
	}

	if isAll || contains(targetList, "query-api") {
		r.logger.Info("mounting query-api routes on /api/v1")
		if objects != nil {
			queryAPI.SetObjectStore(objects)
		}
		queryAPI.RegisterRoutes(mux)
	}

	clientip.SetTrusted(r.cfg.Server.TrustedProxies) // whose X-Forwarded-For is believed (D84)
	rlMiddleware := ratelimit.NewMiddleware(r.cfg.Limits, storeBackend, authn)

	// Sign-in, sessions, ui-config and /me (doc 13 section 3, doc 14 section 2).
	if isAll || contains(targetList, "query-api") {
		h, err := r.buildAuthHandlers(storeBackend, systemBackend, authn)
		if err != nil {
			return err
		}
		h.RegisterRoutes(mux)
		// The identity providers that manage people and groups by themselves (D235).
		if people, ok := storeBackend.(scim.Store); ok {
			scim.New(scim.Deps{
				Store: people, Tenants: h.Tenants, IdPs: storeBackend, Audit: storeBackend, OpenIdPSecrets: h.OpenIdPSecrets,
				PublicURL: r.cfg.Server.PublicURL, Logger: r.logger,
			}).RegisterRoutes(mux)
		}
		if r.cfg.MCP.Enabled {
			if err := r.mountMCP(mux, storeBackend, h, queryAPI, rlMiddleware, safeClient); err != nil {
				return fmt.Errorf("mcp.enabled: %w", err)
			}
		}
	}

	// The SPA owns every path the backend does not (deep links fall back to index.html).
	if isWebUI {
		r.logger.Info("serving the web UI on /")
		mux.Handle("/", ui.Handler(ui.Options{HSTS: strings.HasPrefix(r.cfg.Server.PublicURL, "https://")}))
	}

	httpServer := &http.Server{
		Addr:              r.cfg.Server.HTTPAddr,
		Handler:           telemetry.RequestIDMiddleware(telemetry.LogFailuresMiddleware(telemetry.HTTPMiddleware(rlMiddleware.Wrap(queryAPI.Audited(mux))))),
		ReadHeaderTimeout: 5 * time.Second,
	}

	return r.serve(ctx, httpServer, pgStore, stopJobs, errOperatorChan, errOpsChan)
}

// serve says that the process is ready, waits for the signal to stop, and takes the process down in order: first the
// requests, then the jobs, then the database. httpServer is nil in a process that only runs jobs.
func (r *Runner) serve(ctx context.Context, httpServer *http.Server, pgStore *store.PostgresStore, stopJobs func(), errOperatorChan, errOpsChan <-chan error) error {
	errHTTPChan := make(chan error, 1)
	if httpServer != nil {
		// The port is open before the process says that it is ready: the Service sends requests from that moment on.
		listener, err := (&net.ListenConfig{}).Listen(context.WithoutCancel(ctx), "tcp", httpServer.Addr)
		if err != nil {
			return fmt.Errorf("http server error: %w", err)
		}
		go func() {
			if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
				errHTTPChan <- fmt.Errorf("http server error: %w", err)
			}
		}()
	}

	r.ops.SetReady(true)
	r.logger.Info("rampart initialized and ready", "target", r.cfg.Target)

	// Wait for context cancellation or unrecoverable server failure
	select {
	case <-ctx.Done():
		r.logger.Info("shutdown signal received, initiating graceful teardown")
	case err := <-errOperatorChan:
		return err
	case err := <-errOpsChan:
		return err
	case err := <-errHTTPChan:
		return err
	}

	// Requests still arrive for a moment after the signal: the pod leaves the Service at the same time, not before (D217).
	r.ops.SetReady(false)
	if d := r.cfg.Server.DrainDelay; d > 0 && httpServer != nil {
		r.logger.Info("not ready; still answering while traffic moves away", "for", d)
		select {
		case <-time.After(d):
		case err := <-errHTTPChan:
			return err
		}
	}

	if httpServer != nil {
		httpCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = httpServer.Shutdown(httpCtx)
		cancel()
	}
	stopJobs() // they were told to stop with the signal, so this waits for what is left of their time
	opsCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = r.ops.Shutdown(opsCtx) // last: the liveness probe still asks while a long job finishes
	if pgStore != nil {
		pgStore.Close()
	}

	r.logger.Info("rampart shutdown complete")
	return nil
}

func contains(slice []string, val string) bool {
	for _, item := range slice {
		if strings.TrimSpace(item) == val {
			return true
		}
	}
	return false
}

// ensureDefaultTenant creates the built-in tenant. Tenants are written by rampart_system
// (D4), so with Postgres and no system URL the tenant must already exist.
func (r *Runner) ensureDefaultTenant(ctx context.Context, app, sys store.Store, id uuid.UUID) error {
	if sys == nil {
		sys = app
	}
	err := sys.CreateTenant(ctx, &domain.Tenant{ID: id, Slug: "default", DisplayName: "Default Tenant", CreatedAt: time.Now().UTC()})
	if err == nil {
		return nil
	}
	if _, gerr := app.GetTenant(ctx, id); gerr == nil {
		return nil // already provisioned by the operator or a previous boot
	}
	return fmt.Errorf("default tenant is missing and could not be created (set database.systemUrl): %w", err)
}

// bootstrapAdminToken issues the first admin token. It is never written to the log
// when a database is used: it goes to auth.bootstrapAdminTokenFile (0600), once.
func (r *Runner) bootstrapAdminToken(ctx context.Context, authn *auth.Authenticator, _ store.Store, tenantID uuid.UUID, persistent bool) error {
	path := r.cfg.Auth.BootstrapAdminTokenFile
	if !persistent { // in-memory dev mode: nothing survives a restart anyway
		token := authn.DefaultAdminToken(tenantID)
		r.logger.Warn("dev mode admin token (in-memory store only)", "tenant_id", tenantID, "admin_token", token)
		return nil
	}
	if path == "" {
		r.logger.Warn("no auth.bootstrapAdminTokenFile set: no admin token was issued; create one with the CLI or set the file")
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		return nil // token already issued on an earlier boot
	}
	token := authn.DefaultAdminToken(tenantID)
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return fmt.Errorf("writing bootstrap admin token: %w", err)
	}
	r.logger.Info("bootstrap admin token written", "path", path, "tenant_id", tenantID)
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (r *Runner) autoApplyDefaultResources(ctx context.Context, configStore store.Store) {
	candidates := []string{
		"/etc/rampart/resources.yaml",
		"/etc/rampart/resources.json",
		"deploy/compose/resources/default-resources.yaml",
		"deploy/compose/resources/default-resources.json",
	}

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			var appStore apply.ConfigStore
			if cs, ok := configStore.(apply.ConfigStore); ok {
				appStore = cs
			} else {
				appStore = apply.NewMemoryConfigStore()
			}
			applier := apply.NewApplier(appStore)
			results, err := applier.ApplyMultiDocument(ctx, data)
			if err != nil {
				r.logger.Warn("failed to auto-apply declarative resources on boot", "path", path, "err", err)
			} else {
				r.logger.Info("auto-applied declarative resources on boot", "path", path, "count", len(results))
			}
			break
		}
	}
}

// mountMCP serves the MCP endpoint and the pages with which a person connects an assistant (D242). Its tools call the API within this process.
func (r *Runner) mountMCP(mux *http.ServeMux, st store.Store, h *auth.Handlers, api *query.API, limits *ratelimit.Middleware, safe *connectors.SafeClient) error {
	grants, ok := st.(auth.AssistantStore)
	if !ok {
		return errors.New("needs PostgreSQL")
	}
	key, err := readSecretFile(r.cfg.Auth.Session.KeyFile)
	if err != nil {
		return fmt.Errorf("auth.session.keyFile: %w", err)
	}
	deps := auth.OAuthDeps{Store: grants, Sessions: h.Sessions, Audit: st, PublicURL: r.cfg.Server.PublicURL, Logger: r.logger}
	if t, ok := st.(interface {
		GetTenant(ctx context.Context, id uuid.UUID) (*domain.Tenant, error)
	}); ok {
		deps.Tenants = t
	}
	if r.cfg.MCP.ClientDocuments {
		deps.Fetch = safe.HTTPClient(uuid.Nil, "")
	}
	o, err := auth.NewOAuth(deps, key)
	if err != nil {
		return err
	}
	o.RegisterRoutes(mux)
	rest := http.NewServeMux()
	api.RegisterRoutes(rest)
	(&mcpserver.Handler{REST: api.Audited(rest), Grants: grants, OAuth: o, Version: version.Version, Allow: limits.AllowUser, Logger: r.logger}).Routes(mux)
	api.SetAssistantURL(o.ResourceURL())
	r.logger.Info("assistants may connect", "url", o.ResourceURL(), "client_documents", r.cfg.MCP.ClientDocuments)
	return nil
}

// buildAuthHandlers wires the browser auth endpoints. Sessions exist when there is a way to sign in:
// an OIDC provider and/or the local administrator. With neither, the endpoints still exist (ui-config
// reports no sign-in method) so the UI can say so instead of failing.
func (r *Runner) buildAuthHandlers(st, sys store.Store, authn *auth.Authenticator) (*auth.Handlers, error) {
	tenants, ok := st.(auth.TenantLookup)
	if !ok {
		return nil, fmt.Errorf("the store cannot look up tenants by slug")
	}
	allowlist, err := r.cfg.Connectors.SSRFAllowlist.ToPlatformSSRFAllowlist()
	if err != nil {
		return nil, fmt.Errorf("connectors.ssrfAllowlist: %w", err)
	}
	// Do not pass connectors.ssrfAllowlist to tenant-managed IdPs (deps.IdPSSRFAllowlist stays nil, public-only);
	// only the deployment-configured platform OIDC client below uses allowlist.
	deps := auth.HandlerDeps{
		Identity: st, Tenants: tenants, Authn: authn, Logger: r.logger,
		Product: "Rampart", Version: version.Version, Local: st, Audit: st,
		IdPs: st, PublicURL: r.cfg.Server.PublicURL,
	}
	// An identity provider ends sessions in any tenant (D199): only the system connection can, since row-level
	// security hides other tenants' sessions from the application role. Without it those requests are refused.
	if rv, ok := sys.(auth.SessionRevoker); ok && sys != nil {
		deps.Revoker = rv
	} else {
		r.logger.Warn("no system database connection: SAML Single Logout and OIDC back-channel logout are refused")
	}
	if ps, ok := st.(auth.SCIMStore); ok {
		deps.SCIM = ps
	}
	if rs, ok := st.(auth.SAMLReplayStore); ok {
		deps.SAMLReplay = rs // the PostgreSQL store; without it SAML sign-in is refused (D172)
	}
	// The operator seals an identity provider's Secrets with this key; sign-in opens them with it (D198).
	if key, kerr := readSecretFile(r.cfg.Auth.Session.KeyFile); kerr == nil {
		if cipher, cerr := secrets.NewCipher(key); cerr == nil {
			deps.OpenIdPSecrets = cipher.Decrypt
		}
	}
	oc := r.cfg.Auth.OIDC
	ba := r.cfg.Auth.BootstrapAdmin
	hasOIDC := oc.Issuer != ""
	hasLocal := ba.PasswordFile != ""
	if !hasOIDC && !hasLocal {
		r.logger.Warn("no sign-in method is configured (auth.oidc.issuer, auth.bootstrapAdmin.passwordFile): browser sign-in is disabled, API tokens still work")
		return auth.NewHandlers(deps), nil
	}

	key, err := readSecretFile(r.cfg.Auth.Session.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("auth.session.keyFile: %w", err)
	}
	secure := strings.HasPrefix(r.cfg.Server.PublicURL, "https://")
	sessions, err := auth.NewSessionManager(st, auth.SessionConfig{
		Key: key, Secure: secure, Idle: r.cfg.Auth.Session.IdleTimeout, Absolute: r.cfg.Auth.Session.AbsoluteTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("auth.session.keyFile: %w", err)
	}
	authn.SetSessions(sessions)
	deps.Sessions = sessions

	// D3: local sign-in is refused once an identity provider is configured, unless keepEnabled says so.
	deps.LocalLoginEnabled = hasLocal && (!hasOIDC || ba.KeepEnabled)
	switch {
	case hasLocal && deps.LocalLoginEnabled && hasOIDC:
		r.logger.Warn("the local administrator stays enabled next to single sign-on (auth.bootstrapAdmin.keepEnabled)")
	case hasLocal && !hasOIDC:
		r.logger.Info("local administrator sign-in enabled (no identity provider is configured)")
	case hasLocal:
		r.logger.Info("local administrator sign-in is off because an identity provider is configured; set auth.bootstrapAdmin.keepEnabled to keep it")
	}

	if hasOIDC {
		var secret []byte
		if oc.ClientSecretFile != "" {
			if secret, err = readSecretFile(oc.ClientSecretFile); err != nil {
				return nil, fmt.Errorf("auth.oidc.clientSecretFile: %w", err)
			}
		}
		policy := auth.RolePolicy{DefaultRole: auth.Role(oc.DefaultRole)}
		for _, b := range oc.Bindings {
			policy.Bindings = append(policy.Bindings, auth.Binding{Kind: b.Kind, Name: b.Name, Role: auth.Role(b.Role)})
		}
		deps.Policy = policy
		allowLoopback := false
		if u, uerr := url.Parse(oc.Issuer); uerr == nil {
			h := u.Hostname()
			if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() || strings.EqualFold(h, "localhost") {
				allowLoopback = true
			}
		}
		deps.OIDC = auth.NewOIDCClient(auth.OIDCConfig{
			Issuer: oc.Issuer, ClientID: oc.ClientID, ClientSecret: string(secret),
			RedirectURL: strings.TrimRight(r.cfg.Server.PublicURL, "/") + "/auth/oidc/default/callback",
			Scopes:      oc.Scopes, GroupsClaim: oc.GroupsClaim, RequireEmailVerified: oc.RequireEmailVerified,
			HTTPClient: auth.NewIdPHTTPClient(10*time.Second, allowlist, allowLoopback),
		})
		r.logger.Info("browser sign-in enabled", "issuer", oc.Issuer, "redirect", strings.TrimRight(r.cfg.Server.PublicURL, "/")+"/auth/oidc/default/callback")
	}
	return auth.NewHandlers(deps), nil
}

// BootstrapLocalAdmin creates the first local administrator, once (D3, doc 14 section 1). The password
// comes from auth.bootstrapAdmin.passwordFile; if that file does not exist a random password is generated
// into it with mode 0600. The password is never logged. An existing account is left alone, so a password
// changed later with `rampart admin set-password` survives restarts.
func (r *Runner) bootstrapLocalAdmin(ctx context.Context, st store.Store) error {
	ba := r.cfg.Auth.BootstrapAdmin
	if ba.PasswordFile == "" {
		return nil
	}
	tenants, ok := st.(auth.TenantLookup)
	if !ok {
		return fmt.Errorf("the store cannot look up tenants by slug")
	}
	tenant, err := tenants.GetTenantBySlug(ctx, ba.Tenant)
	if err != nil || tenant == nil {
		return fmt.Errorf("auth.bootstrapAdmin.tenant %q does not exist: %v", ba.Tenant, err)
	}
	if existing, err := st.GetLocalAdmin(ctx, tenant.ID, ba.Username); err != nil {
		return err
	} else if existing != nil {
		return nil
	}

	password, generated, err := ReadOrGeneratePassword(ba.PasswordFile)
	if err != nil {
		return fmt.Errorf("auth.bootstrapAdmin.passwordFile: %w", err)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	userID, err := st.UpsertUser(ctx, auth.User{Issuer: auth.LocalIssuer, Subject: ba.Username, Name: "Local administrator"})
	if err != nil {
		return err
	}
	if err := st.UpsertMember(ctx, tenant.ID, userID, auth.RoleAdmin); err != nil {
		return err
	}
	created, err := st.CreateLocalAdmin(ctx, auth.LocalAdmin{
		ID: domain.NewID(), TenantID: tenant.ID, UserID: userID, Username: ba.Username, PasswordHash: hash,
	})
	if err != nil {
		return err
	}
	if created {
		r.logger.Info("local administrator created", "username", ba.Username, "tenant", ba.Tenant,
			"passwordFile", ba.PasswordFile, "passwordGenerated", generated)
	}
	return nil
}

// ReadOrGeneratePassword reads the password from path, or generates one (24 characters) and writes it
// there with mode 0600, exclusively, so a concurrent start cannot overwrite it.
func ReadOrGeneratePassword(path string) (password string, generated bool, err error) {
	if b, rerr := os.ReadFile(path); rerr == nil {
		pw := strings.TrimRight(string(b), "\r\n")
		if len(pw) < auth.MinPasswordLength {
			return "", false, auth.ErrWeakPassword
		}
		return pw, false, nil
	} else if !os.IsNotExist(rerr) {
		return "", false, rerr
	}
	pw, err := auth.GeneratePassword(24)
	if err != nil {
		return "", false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) { // another replica wrote it first
			return ReadOrGeneratePassword(path)
		}
		return "", false, fmt.Errorf("cannot write the generated password (is the directory writable?): %w", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(pw + "\n"); err != nil {
		return "", false, err
	}
	return pw, true, nil
}

// buildObjectStore connects the S3 client when an endpoint is configured; without one, presigned uploads
// are off and POST /ingest/v1/reports still works. It does not contact the storage except to make
// sure the bucket exists.
func (r *Runner) buildObjectStore(ctx context.Context) (objectstore.Store, error) {
	oc := r.cfg.ObjectStorage
	if oc.Endpoint == "" {
		r.logger.Warn("object storage is not configured: presigned uploads are disabled")
		return nil, nil
	}
	var access, secret []byte
	var err error
	if oc.AccessKeyFile != "" {
		if access, err = readSecretFile(oc.AccessKeyFile); err != nil {
			return nil, fmt.Errorf("reading the object storage access key: %w", err)
		}
	}
	if oc.SecretKeyFile != "" {
		if secret, err = readSecretFile(oc.SecretKeyFile); err != nil {
			return nil, fmt.Errorf("reading the object storage secret key: %w", err)
		}
	}
	s3, err := objectstore.NewS3(ctx, objectstore.S3Config{
		Endpoint: oc.Endpoint, ExternalEndpoint: oc.ExternalEndpoint, Region: oc.Region, Bucket: oc.BucketRaw,
		AccessKey: string(access), SecretKey: string(secret), UsePathStyle: oc.UsePathStyle,
	})
	if err != nil {
		return nil, fmt.Errorf("object storage: %w", err)
	}
	// The bucket is created lazily and may not be reachable yet at start: log, do not fail the process.
	if err := s3.EnsureBucket(ctx); err != nil {
		r.logger.Warn("object storage bucket is not ready yet", "error", err)
	}
	return s3, nil
}

// readSecretFile reads a secret from a file, dropping trailing newlines only.
func readSecretFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(b), "\r\n")), nil
}

// operatorRESTConfig finds the cluster the operator reconciles. It returns (nil, "") when there is none.
// It deliberately ignores ~/.kube/config and $KUBECONFIG.
func (r *Runner) operatorRESTConfig() (*rest.Config, string, error) {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		c, err := rest.InClusterConfig()
		// Every pod has the variable, but one with automountServiceAccountToken off has no token: it has no access to
		// the API, so there is no cluster to reconcile (D206).
		if !errors.Is(err, fs.ErrNotExist) {
			return c, "in-cluster", err
		}
	}
	if path := r.cfg.Operator.Kubeconfig; path != "" {
		c, err := clientcmd.BuildConfigFromFlags("", path)
		return c, "kubeconfig " + path, err
	}
	return nil, "", nil
}

// startCollector reads the reports that tools keep in the cluster (D236), as the ClusterScanSources say; without one it reads nothing.
func (r *Runner) startCollector(ctx context.Context, gw *ingest.Gateway, sys *store.PostgresStore, objects bool) (started bool, err error) {
	rc, source, err := r.operatorRESTConfig()
	switch {
	case err != nil:
		return false, fmt.Errorf("collector: loading cluster configuration from %s: %w", source, err)
	case rc == nil:
		return false, nil // no cluster: the operator has said so
	case sys == nil || !objects:
		r.logger.Warn("collector: a ClusterScanSource needs the system database role (database.systemUrl) and object storage; no report of the cluster is read")
		return false, nil
	}
	cluster, err := kube.New(rc)
	if err != nil {
		return false, fmt.Errorf("collector: %w", err)
	}
	c := &collector.Collector{Cluster: cluster, Ingest: gw.ClusterReports(), Store: sys, Log: r.logger, Now: time.Now}
	go c.Run(ctx, sys, sys.Pool(), 30*time.Second)
	return true, nil
}

func (r *Runner) startOperator(ctx context.Context, st store.Store, sys *store.PostgresStore, errCh chan<- error) error {
	mode := r.cfg.Operator.Mode
	if mode == "off" {
		return nil
	}
	rc, source, err := r.operatorRESTConfig()
	if err != nil {
		return fmt.Errorf("operator: loading cluster configuration from %s: %w", source, err)
	}
	if rc == nil {
		if mode == "on" {
			return fmt.Errorf("operator.mode=on but there is no in-cluster configuration (not in a cluster, or no ServiceAccount token is mounted) and no --kubeconfig")
		}
		r.logger.Info("operator not started: not in a cluster, or no ServiceAccount token is mounted, and no --kubeconfig (operator.mode=auto)")
		return nil
	}
	if sys == nil {
		return fmt.Errorf("the operator writes configuration as rampart_system: set database.systemUrl")
	}
	configStore, ok := store.Store(sys).(apply.ConfigStore)
	if !ok {
		return fmt.Errorf("the system store cannot hold configuration")
	}

	var secretStore operator.SecretMaterialStore
	if key, kerr := readSecretFile(r.cfg.Auth.Session.KeyFile); kerr == nil {
		cipher, cerr := secrets.NewCipher(key)
		if cerr != nil {
			return fmt.Errorf("auth.session.keyFile: %w", cerr)
		}
		secretStore = &operator.EncryptingSecretStore{Inner: sys, Cipher: cipher}
	} else {
		r.logger.Warn("auth.session.keyFile is not set or unreadable: Secrets referenced by ScanSources will not be synced", "err", kerr)
	}

	ns := firstNonEmpty(r.cfg.Operator.Namespace, os.Getenv("POD_NAMESPACE"))
	// Error is ignored here because cfg.Connectors.SSRFAllowlist is strictly validated during config loading on startup.
	allowlist, _ := r.cfg.Connectors.SSRFAllowlist.ToPlatformSSRFAllowlist()
	checker := connectors.NewDefaultChecker(connectors.NewSafeClientWithConfig(connectors.SafeClientConfig{
		Allowlist:     allowlist,
		AllowLoopback: allowlist != nil && allowlist.AllowLoopback,
	}), allowlist)
	if ts, ok := configStore.(domain.TrackerStore); ok {
		checker.SetTrackerStore(ts)
	}
	if em, eerr := operator.NewEventEmitter(rc, ns, r.logger); eerr == nil {
		r.kubeEvents = em.Emit
	} else {
		r.logger.Warn("Kubernetes Events are off", "err", eerr)
	}
	r.logger.Info("operator starting", "cluster", source, "leaderElectionNamespace", ns)
	go func() {
		errCh <- operator.Run(ctx, operator.ManagerConfig{
			REST: rc, Store: configStore, SecretStore: secretStore, Logger: r.logger,
			LeaderElectionNamespace: ns, SecretReaderClusterRole: r.cfg.Operator.SecretReaderClusterRole,
			ServiceAccountName: r.cfg.Operator.ServiceAccount, ServiceAccountNamespace: ns,
			SSRFAllowlist: allowlist, ConnectorChecker: checker,
			PublicURL: r.cfg.Server.PublicURL,
		})
	}()
	return nil
}

// announceFeedRound tells everyone about a feed sync round, the scheduled one and the one asked for on the page, whether
// it went well or not: a notification for every tenant (and its notifiers), and a Kubernetes Event in the namespace.
func (r *Runner) announceFeedRound(ctx context.Context, sys *store.PostgresStore, router *connectors.NotificationRouter, rs []enrich.FeedResult) {
	title, body, failed := enrich.Summarize(rs)
	kind, evType, reason := domain.NotifyFeedSync, "Normal", "FeedSynced"
	if failed {
		kind, evType, reason = domain.NotifyFeedSyncFailed, "Warning", "FeedSyncFailed"
	}
	if r.kubeEvents != nil {
		r.kubeEvents(ctx, evType, reason, title+"\n"+body)
	}
	ids, err := sys.ListTenantIDs(ctx)
	if err != nil {
		r.logger.Warn("feed sync: could not list tenants to notify", "err", err)
		return
	}
	for _, id := range ids {
		n := &domain.Notification{Kind: kind, Title: title, Body: body, Link: "/integrations"}
		if err := sys.CreateNotification(ctx, id, n); err != nil {
			r.logger.Warn("feed sync: notification not stored", "tenant", id, "err", err)
			continue
		}
		if router != nil {
			_ = router.RouteInAppNotification(ctx, id, n)
		}
	}
}

// loadProvenanceVerifier reads the roots of trust for SLSA provenance (D194). A file that is set but cannot be used is
// a mistake to fix, not a feature to switch off quietly: the server does not start.
func loadProvenanceVerifier(path string) (*provenance.Verifier, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("provenance: reading trusted roots %s: %w", path, err)
	}
	v, err := provenance.NewVerifier(raw)
	if err != nil {
		return nil, fmt.Errorf("provenance: %s: %w", path, err)
	}
	return v, nil
}
