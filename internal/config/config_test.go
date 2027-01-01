package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rampart/internal/config"
)

func TestDefaultConfig(t *testing.T) {
	cfg := config.DefaultConfig()

	if cfg.Target != "all" {
		t.Errorf("expected default target 'all', got %q", cfg.Target)
	}
	if cfg.Server.HTTPAddr != ":8080" {
		t.Errorf("expected HTTP addr ':8080', got %q", cfg.Server.HTTPAddr)
	}
	if cfg.Server.OpsAddr != ":9090" {
		t.Errorf("expected Ops addr ':9090', got %q", cfg.Server.OpsAddr)
	}
	if cfg.Ingest.BatchRows != 5000 {
		t.Errorf("expected batch rows 5000, got %d", cfg.Ingest.BatchRows)
	}
	if cfg.Ingest.MaxReportBytes != 536870912 {
		t.Errorf("expected 512MB (536870912 bytes), got %d", cfg.Ingest.MaxReportBytes)
	}
	if cfg.Operator.Mode != "auto" {
		t.Errorf("expected operator mode 'auto', got %q", cfg.Operator.Mode)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config failed validation: %v", err)
	}
}

func TestLoadWithFlags(t *testing.T) {
	args := []string{
		"-target=ingest-gateway",
		"-http-addr=:8000",
		"-ops-addr=:9000",
		"-log-level=debug",
		"-log-format=text",
		"-operator=on",
	}

	cfg, err := config.Load(args)
	if err != nil {
		t.Fatalf("failed to load config with flags: %v", err)
	}

	if cfg.Target != "ingest-gateway" {
		t.Errorf("expected target 'ingest-gateway', got %q", cfg.Target)
	}
	if cfg.Server.HTTPAddr != ":8000" {
		t.Errorf("expected HTTP addr ':8000', got %q", cfg.Server.HTTPAddr)
	}
	if cfg.Server.OpsAddr != ":9000" {
		t.Errorf("expected Ops addr ':9000', got %q", cfg.Server.OpsAddr)
	}
	if cfg.Telemetry.LogLevel != "debug" {
		t.Errorf("expected log level 'debug', got %q", cfg.Telemetry.LogLevel)
	}
	if cfg.Telemetry.LogFormat != "text" {
		t.Errorf("expected log format 'text', got %q", cfg.Telemetry.LogFormat)
	}
	if cfg.Operator.Mode != "on" {
		t.Errorf("expected operator mode 'on', got %q", cfg.Operator.Mode)
	}
}

// D242: assistants connect only where somebody turned it on. Reading their documents is on, and can be turned off.
func TestLoad_MCP(t *testing.T) {
	load := func() config.MCPConfig {
		t.Helper()
		cfg, err := config.Load(nil)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.MCP
	}
	if got := load(); got != (config.MCPConfig{ClientDocuments: true}) {
		t.Errorf("as it comes: %+v", got)
	}
	t.Setenv("RAMPART_MCP_ENABLED", "true")
	t.Setenv("RAMPART_MCP_CLIENT_DOCUMENTS", "false")
	if got := load(); got != (config.MCPConfig{Enabled: true}) {
		t.Errorf("from the environment: %+v", got)
	}
}

func TestLoadWithEnv(t *testing.T) {
	t.Setenv("RAMPART_TARGET", "worker")
	t.Setenv("RAMPART_SERVER_HTTP_ADDR", ":8088")
	t.Setenv("RAMPART_INGEST_BATCH_ROWS", "2500")

	cfg, err := config.Load([]string{})
	if err != nil {
		t.Fatalf("failed to load config with env: %v", err)
	}

	if cfg.Target != "worker" {
		t.Errorf("expected target 'worker', got %q", cfg.Target)
	}
	if cfg.Server.HTTPAddr != ":8088" {
		t.Errorf("expected HTTP addr ':8088', got %q", cfg.Server.HTTPAddr)
	}
	if cfg.Ingest.BatchRows != 2500 {
		t.Errorf("expected batch rows 2500, got %d", cfg.Ingest.BatchRows)
	}
}

// D6: the file uses the documented keys (server.http.addr, database.directUrl, auth.oidc.*).
func TestConfigFileFollowsD6Shape(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := `
server:
  http: {addr: ":18080"}
  ops: {addr: ":19090"}
  publicUrl: https://rampart.example.com
database:
  directUrl: postgres://direct
  migrateUrl: postgres://owner
auth:
  session: {keyFile: /run/secrets/session, idleTimeout: 2h}
  oidc:
    issuer: https://idp.example.com
    clientId: rampart
    clientSecretFile: /run/secrets/oidc
    defaultRole: triager
    bindings:
      - {kind: group, name: sec-admins, role: admin}
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAMPART_CONFIG_FILE", path)
	cfg, err := config.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.HTTPAddr != ":18080" || cfg.Server.OpsAddr != ":19090" || cfg.Server.PublicURL != "https://rampart.example.com" {
		t.Errorf("server: %+v", cfg.Server)
	}
	if cfg.Database.DirectURL != "postgres://direct" || cfg.Database.MigrateURL != "postgres://owner" {
		t.Errorf("database: %+v", cfg.Database)
	}
	o := cfg.Auth.OIDC
	if o.Issuer != "https://idp.example.com" || o.DefaultRole != "triager" || len(o.Bindings) != 1 || o.Bindings[0].Role != "admin" {
		t.Errorf("oidc: %+v", o)
	}
	if cfg.Auth.Session.IdleTimeout != 2*time.Hour || cfg.Auth.Session.AbsoluteTimeout != 24*time.Hour {
		t.Errorf("session: %+v (absolute must keep its 24h default)", cfg.Auth.Session)
	}
	// env beats file
	t.Setenv("RAMPART_AUTH_OIDC_DEFAULT_ROLE", "viewer")
	t.Setenv("RAMPART_AUTH_OIDC_BINDINGS", "user:alice@example.com=admin,group:devs=triager")
	cfg, _ = config.Load(nil)
	if cfg.Auth.OIDC.DefaultRole != "viewer" || len(cfg.Auth.OIDC.Bindings) != 2 || cfg.Auth.OIDC.Bindings[0].Name != "alice@example.com" {
		t.Errorf("env must override the file: %+v", cfg.Auth.OIDC)
	}
}

func TestOIDCNeedsSessionKeyAndPublicURL(t *testing.T) {
	emptyCfg := filepath.Join(t.TempDir(), "none.yaml")
	if err := os.WriteFile(emptyCfg, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAMPART_CONFIG_FILE", emptyCfg)
	t.Setenv("RAMPART_AUTH_OIDC_ISSUER", "https://idp.example.com")
	t.Setenv("RAMPART_AUTH_OIDC_CLIENT_ID", "rampart")
	if _, err := config.Load(nil); err == nil {
		t.Fatal("an issuer without a session key and a public URL must be refused")
	}
	t.Setenv("RAMPART_AUTH_SESSION_KEY_FILE", "/k")
	t.Setenv("RAMPART_SERVER_PUBLIC_URL", "https://rampart.example.com")
	if _, err := config.Load(nil); err != nil {
		t.Fatalf("complete OIDC settings must load: %v", err)
	}
	t.Setenv("RAMPART_AUTH_OIDC_DEFAULT_ROLE", "superuser")
	if _, err := config.Load(nil); err == nil {
		t.Fatal("an unknown default role must be refused")
	}
}

func TestConnectorsSSRFAllowlistConfig(t *testing.T) {
	// 1. Wildcard '*' in hosts must be rejected
	c := config.SSRFAllowlistConfig{
		Hosts: []string{"*"},
	}
	if _, err := c.ToPlatformSSRFAllowlist(); err == nil {
		t.Fatal("expected wildcard '*' in SSRF allowlist to be rejected, got nil")
	}

	// 2. Invalid CIDR must be rejected
	cInvalidCIDR := config.SSRFAllowlistConfig{
		CIDRs: []string{"not-a-cidr"},
	}
	if _, err := cInvalidCIDR.ToPlatformSSRFAllowlist(); err == nil {
		t.Fatal("expected invalid CIDR to be rejected, got nil")
	}

	// 3. Valid CIDR and host converts properly
	// 3. An exception that names no tenants or connector types is refused (D77)
	for name, c := range map[string]config.SSRFAllowlistConfig{
		"no scope":      {Hosts: []string{"service.internal.svc"}},
		"no types":      {Hosts: []string{"service.internal.svc"}, Tenants: []string{"*"}},
		"bad tenant":    {Hosts: []string{"service.internal.svc"}, Tenants: []string{"payments"}, ConnectorTypes: []string{"*"}},
		"unknown type":  {Hosts: []string{"service.internal.svc"}, Tenants: []string{"*"}, ConnectorTypes: []string{"sonarqube"}},
		"http no scope": {AllowInternalHTTP: true},
	} {
		if _, err := c.ToPlatformSSRFAllowlist(); err == nil {
			t.Errorf("%s: expected the allowlist to be refused", name)
		}
	}

	// 4. A scoped allowlist converts properly
	cValid := config.SSRFAllowlistConfig{
		CIDRs:             []string{"10.96.0.0/12"},
		Hosts:             []string{"jira.internal.svc"},
		AllowInternalHTTP: true,
		Tenants:           []string{"0193a1c2-0000-7000-8000-000000000001"},
		ConnectorTypes:    []string{"jira"},
	}
	al, err := cValid.ToPlatformSSRFAllowlist()
	if err != nil {
		t.Fatalf("expected valid config to succeed, got: %v", err)
	}
	if len(al.AllowedCIDRs) != 1 || len(al.AllowedHosts) != 1 || !al.AllowInternalHTTP {
		t.Errorf("unexpected allowlist fields: %+v", al)
	}
}

// docs/54 W1: analysis.versionComparison defaults to ecosystem, reads the environment, and refuses an unknown mode.
func TestAnalysisVersionComparison(t *testing.T) {
	if got := config.DefaultConfig().Analysis.VersionComparison; got != "ecosystem" {
		t.Fatalf("default: %q, want ecosystem", got)
	}
	t.Setenv("RAMPART_ANALYSIS_VERSION_COMPARISON", "Ecosystem")
	cfg, err := config.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Analysis.VersionComparison != "ecosystem" {
		t.Fatalf("from the environment: %q", cfg.Analysis.VersionComparison)
	}
	cfg.Analysis.VersionComparison = "strict"
	if err := cfg.Validate(); err == nil {
		t.Fatal("an unknown mode must be refused")
	}
}

// docs/54 W4, D159: SBOM retention sits beside the other retention values, in the file and in the environment, and is
// validated with them.
func TestSBOMRetention(t *testing.T) {
	d := config.DefaultConfig().Retention.SBOMs
	if d.KeepPerTrack != 50 || d.MaxAgeDays != 400 {
		t.Fatalf("defaults: %+v, want 50 per track and 400 days", d)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("retention:\n  sboms: {keepPerTrack: 10, maxAgeDays: 90}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAMPART_CONFIG_FILE", path)
	cfg, err := config.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.SBOMs.KeepPerTrack != 10 || cfg.Retention.SBOMs.MaxAgeDays != 90 || cfg.Retention.RunResultsDays != 30 {
		t.Fatalf("from the file: %+v", cfg.Retention)
	}
	t.Setenv("RAMPART_RETENTION_SBOMS_KEEP_PER_TRACK", "0")
	t.Setenv("RAMPART_RETENTION_SBOMS_MAX_AGE_DAYS", "30")
	if cfg, err = config.Load(nil); err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.SBOMs.KeepPerTrack != 0 || cfg.Retention.SBOMs.MaxAgeDays != 30 {
		t.Fatalf("the environment beats the file: %+v", cfg.Retention.SBOMs)
	}
	for _, bad := range []string{"-1", "many"} {
		t.Setenv("RAMPART_RETENTION_SBOMS_KEEP_PER_TRACK", bad)
		if _, err := config.Load(nil); err == nil {
			t.Errorf("keepPerTrack %q must be refused", bad)
		}
	}
	t.Setenv("RAMPART_RETENTION_SBOMS_KEEP_PER_TRACK", "5")
	t.Setenv("RAMPART_RETENTION_SBOMS_MAX_AGE_DAYS", "-3")
	if _, err := config.Load(nil); err == nil {
		t.Error("a negative maxAgeDays must be refused")
	}
}

// D194: the trusted roots file comes from the environment the chart sets; none is set by default.
func TestProvenanceTrustedRootsFile(t *testing.T) {
	cfg, err := config.Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provenance.TrustedRootsFile != "" {
		t.Fatalf("default: %q", cfg.Provenance.TrustedRootsFile)
	}
	t.Setenv("RAMPART_PROVENANCE_TRUSTED_ROOTS_FILE", "/etc/rampart/provenance/trusted_root.jsonl")
	if cfg, err = config.Load([]string{}); err != nil || cfg.Provenance.TrustedRootsFile != "/etc/rampart/provenance/trusted_root.jsonl" {
		t.Fatalf("env: %+v %v", cfg.Provenance, err)
	}
}

// D243: the targets that exist are taken, alone and together. A name that nothing answers to is refused with the list.
func TestTargets(t *testing.T) {
	for in, want := range map[string]string{
		"all": "all", "worker": "worker", " ingest-gateway , query-api,web-ui,,operator,collector ": "ingest-gateway query-api web-ui operator collector",
	} {
		cfg, err := config.Load([]string{"-target=" + in})
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := strings.Join(cfg.Targets(), " "); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"parser", "scheduler", "all,notify", "Worker", " , "} {
		_, err := config.Load([]string{"-target=" + in})
		if err == nil || !strings.Contains(err.Error(), "query-api, web-ui, operator, collector, worker") {
			t.Errorf("%q: got %v, want a refusal that lists the targets", in, err)
		}
	}
}

// D243: how long jobs may finish and how many reports are read at once, from the file and from the environment.
func TestJobsConfig(t *testing.T) {
	load := func(yaml string) (config.JobsConfig, error) {
		p := filepath.Join(t.TempDir(), "rampart.yaml")
		if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RAMPART_CONFIG_FILE", p)
		cfg, err := config.Load(nil)
		if err != nil {
			return config.JobsConfig{}, err
		}
		return cfg.Jobs, nil
	}
	if got, err := load("target: all\n"); err != nil || got != (config.JobsConfig{StopTimeout: 10 * time.Second, ParallelReports: 20}) {
		t.Errorf("default: %+v, %v", got, err)
	}
	if got, err := load("jobs: {stopTimeout: 5m, parallelReports: 4}\n"); err != nil || got != (config.JobsConfig{StopTimeout: 5 * time.Minute, ParallelReports: 4}) {
		t.Errorf("file: %+v, %v", got, err)
	}
	for bad, names := range map[string]string{
		"{stopTimeout: 0s}": "jobs.stopTimeout", "{stopTimeout: 31m}": "jobs.stopTimeout",
		"{parallelReports: 0}": "jobs.parallelReports", "{parallelReports: 101}": "jobs.parallelReports",
	} {
		if _, err := load("jobs: " + bad + "\n"); err == nil || !strings.Contains(err.Error(), names) {
			t.Errorf("%s: got %v, want a refusal that names %s", bad, err, names)
		}
	}
	t.Setenv("RAMPART_JOBS_STOP_TIMEOUT", "30m")
	t.Setenv("RAMPART_JOBS_PARALLEL_REPORTS", "100")
	if got, err := load("jobs: {stopTimeout: 5m, parallelReports: 4}\n"); err != nil || got != (config.JobsConfig{StopTimeout: 30 * time.Minute, ParallelReports: 100}) {
		t.Errorf("environment: %+v, %v", got, err)
	}
}

// D257: how many connections a process may open, and how long the first sync waits for the ClusterFeed.
func TestDatabaseConnsAndFeedWait(t *testing.T) {
	cfg, err := config.Load(nil)
	if err != nil || cfg.Database.MaxConns != 15 || cfg.Database.SystemMaxConns != 15 || cfg.Feeds.WaitForResource != 0 {
		t.Fatalf("defaults: %+v, %v", cfg, err)
	}
	t.Setenv("RAMPART_DATABASE_MAX_CONNS", "8")
	t.Setenv("RAMPART_DATABASE_SYSTEM_MAX_CONNS", "12")
	t.Setenv("RAMPART_FEEDS_WAIT_FOR_RESOURCE", "2m")
	if cfg, err = config.Load(nil); err != nil || cfg.Database.MaxConns != 8 || cfg.Database.SystemMaxConns != 12 || cfg.Feeds.WaitForResource != 2*time.Minute {
		t.Fatalf("from the environment: %+v, %v", cfg, err)
	}
	for _, bad := range [][3]string{
		{"RAMPART_DATABASE_MAX_CONNS", "4", "database.maxConns"}, {"RAMPART_DATABASE_MAX_CONNS", "501", "database.maxConns"},
		{"RAMPART_DATABASE_SYSTEM_MAX_CONNS", "11", "database.systemMaxConns"}, {"RAMPART_FEEDS_WAIT_FOR_RESOURCE", "31m", "feeds.waitForResource"},
	} {
		t.Run(bad[0]+"="+bad[1], func(t *testing.T) {
			t.Setenv(bad[0], bad[1])
			if _, err := config.Load(nil); err == nil || !strings.Contains(err.Error(), bad[2]) {
				t.Errorf("want a refusal that names %s, got %v", bad[2], err)
			}
		})
	}
}
