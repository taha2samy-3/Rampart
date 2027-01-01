package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// ReadinessChecker checks if a subsystem is ready.
type ReadinessChecker func(ctx context.Context) error

// OpsServer runs the internal operations endpoints on its own dedicated port (D6).
// It serves /healthz, /readyz and /metrics, and what is added with Handle.
type OpsServer struct {
	server    *http.Server
	ready     atomic.Bool
	checkers  []ReadinessChecker
	startTime time.Time
	metrics   atomic.Pointer[http.Handler]
	mux       *http.ServeMux
}

// NewOpsServer creates an OpsServer bound to the specified address (default :9090).
func NewOpsServer(addr string, checkers ...ReadinessChecker) *OpsServer {
	ops := &OpsServer{
		checkers:  checkers,
		startTime: time.Now(),
	}
	ops.ready.Store(false) // ready only once the server has migrated, bootstrapped and mounted its routes (SetReady)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", ops.handleHealthz)
	mux.HandleFunc("/readyz", ops.handleReadyz)
	mux.HandleFunc("/metrics", ops.handleMetrics)

	ops.mux = mux
	ops.server = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	return ops
}

// Handler returns the underlying HTTP handler (useful for testing).
func (s *OpsServer) Handler() http.Handler {
	return s.server.Handler
}

// Start runs the HTTP listener synchronously until closed.
func (s *OpsServer) Start() error {
	if err := s.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("ops server failed: %w", err)
	}
	return nil
}

// Shutdown gracefully stops the ops server.
func (s *OpsServer) Shutdown(ctx context.Context) error {
	s.ready.Store(false)
	return s.server.Shutdown(ctx)
}

// Handle adds an endpoint for the platform's own machinery. The port has no sign-in: nothing about a tenant belongs here.
func (s *OpsServer) Handle(pattern string, h http.Handler) { s.mux.Handle(pattern, h) }

// SetReady updates the internal readiness flag.
func (s *OpsServer) SetReady(ready bool) {
	s.ready.Store(ready)
}

func (s *OpsServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *OpsServer) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !s.ready.Load() {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	for _, check := range s.checkers {
		if err := check(ctx); err != nil {
			slog.WarnContext(r.Context(), "readiness check failed", "err", err)
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

// SetMetricsHandler replaces the placeholder /metrics body with the real exporter (Setup).
func (s *OpsServer) SetMetricsHandler(h http.Handler) { s.metrics.Store(&h) }

func (s *OpsServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if h := s.metrics.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	w.WriteHeader(http.StatusOK)
	uptime := time.Since(s.startTime).Seconds()
	_, _ = fmt.Fprintf(w, "# HELP rampart_uptime_seconds Process uptime\n# TYPE rampart_uptime_seconds gauge\nrampart_uptime_seconds %.2f\n", uptime)
}
