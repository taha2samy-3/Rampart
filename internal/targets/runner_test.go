package targets_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"rampart/internal/config"
	"rampart/internal/targets"
)

func TestRunnerLifecycle(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.HTTPAddr = "127.0.0.1:0" // Pick free port
	cfg.Server.OpsAddr = "127.0.0.1:0"  // Pick free port
	cfg.Target = "all"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := targets.NewRunner(cfg, logger)

	ctx, cancel := context.WithCancel(context.Background())

	runErrChan := make(chan error, 1)
	go func() {
		runErrChan <- runner.Run(ctx)
	}()

	// Give servers a brief moment to bind and listen
	time.Sleep(100 * time.Millisecond)

	// Trigger cancellation for graceful teardown
	cancel()

	select {
	case err := <-runErrChan:
		if err != nil {
			t.Fatalf("runner returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runner to shut down gracefully")
	}
}

// A pod is told to stop at the moment it leaves the Service, so requests still arrive: for DrainDelay the server says it is
// not ready and answers them (D217).
func TestRunnerAnswersWhileItDrains(t *testing.T) {
	freeAddr := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		return l.Addr().String()
	}
	cfg := config.DefaultConfig()
	cfg.Server.HTTPAddr, cfg.Server.OpsAddr = freeAddr(), freeAddr()
	cfg.Server.DrainDelay = 2 * time.Second
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}} // a new connection each time
	status := func(addr, path string) int {
		res, err := client.Get("http://" + addr + path)
		if err != nil {
			return 0
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	waitFor := func(what string, d time.Duration, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(d); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting: %s", what)
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- targets.NewRunner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(ctx) }()
	waitFor("the server is ready", 20*time.Second, func() bool { return status(cfg.Server.OpsAddr, "/readyz") == http.StatusOK })

	stop := time.Now()
	cancel()
	waitFor("the server says it is not ready", time.Second, func() bool {
		return status(cfg.Server.OpsAddr, "/readyz") == http.StatusServiceUnavailable
	})
	for time.Since(stop) < 1500*time.Millisecond {
		if got := status(cfg.Server.HTTPAddr, "/api/v1/ui-config"); got == 0 {
			t.Fatalf("a request was refused %s after the stop signal", time.Since(stop).Round(time.Millisecond))
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not stop after the drain")
	}
	if took := time.Since(stop); took < cfg.Server.DrainDelay {
		t.Errorf("stopped after %s, before the drain of %s was over", took, cfg.Server.DrainDelay)
	}
	if status(cfg.Server.HTTPAddr, "/") != 0 {
		t.Error("the server still answers after it stopped")
	}
}

// D242: a server that cannot let assistants connect says so at the start, and does not run without what it was told to do.
func TestRunnerSaysWhyAssistantsCannotConnect(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.HTTPAddr, cfg.Server.OpsAddr = "127.0.0.1:0", "127.0.0.1:0"
	cfg.MCP.Enabled = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := targets.NewRunner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "mcp.enabled: needs PostgreSQL") {
		t.Fatalf("got %v", err)
	}
}

// D243: a worker without the queue, or without the reports that it is there to read, says so at the start.
func TestWorkerSaysWhatItNeeds(t *testing.T) {
	for _, target := range []string{"worker", "query-api,worker"} {
		cfg := config.DefaultConfig()
		cfg.Server.HTTPAddr, cfg.Server.OpsAddr, cfg.Target = "127.0.0.1:0", "127.0.0.1:0", target
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := targets.NewRunner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(ctx)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "needs database.url") {
			t.Errorf("%s: got %v", target, err)
		}
	}
}

// The Service sends requests to a pod from the moment it says that it is ready. So the port is open before, and a process that
// cannot open it never says it.
func TestRunnerIsReadyOnlyWithItsPortOpen(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.HTTPAddr, cfg.Server.OpsAddr = taken.Addr().String(), free.Addr().String()
	_ = free.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = targets.NewRunner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("got %v", err)
	}
	client := &http.Client{Timeout: time.Second}
	res, err := client.Get("http://" + cfg.Server.OpsAddr + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("/readyz answers %d without the port of the API", res.StatusCode)
	}
}
