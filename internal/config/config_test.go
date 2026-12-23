package config_test

import (
	"os"
	"path/filepath"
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
	t.Setenv("RAMPART_TARGET", "parser")
	t.Setenv("RAMPART_SERVER_HTTP_ADDR", ":8088")
	t.Setenv("RAMPART_INGEST_BATCH_ROWS", "2500")

	cfg, err := config.Load([]string{})
	if err != nil {
		t.Fatalf("failed to load config with env: %v", err)
	}

	if cfg.Target != "parser" {
		t.Errorf("expected target 'parser', got %q", cfg.Target)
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
	t.Setenv("RAMPART_CONFIG_FILE", filepath.Join(t.TempDir(), "none.yaml"))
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
