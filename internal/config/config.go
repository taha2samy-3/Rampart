package config

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
	"rampart/internal/domain"
)

// Config represents the complete runtime configuration tree (normative D6).
type Config struct {
	Target        string              `json:"target" yaml:"target"`
	Server        ServerConfig        `json:"server" yaml:"server"`
	Database      DatabaseConfig      `json:"database" yaml:"database"`
	ObjectStorage ObjectStorageConfig `json:"object_storage" yaml:"objectStorage"`
	Ingest        IngestConfig        `json:"ingest" yaml:"ingest"`
	Analysis      AnalysisConfig      `json:"analysis" yaml:"analysis"`
	Telemetry     TelemetryConfig     `json:"telemetry" yaml:"telemetry"`
	Operator      OperatorConfig      `json:"operator" yaml:"operator"`
	Auth          AuthConfig          `json:"auth" yaml:"auth"`
	Feeds         FeedsConfig         `json:"feeds" yaml:"feeds"`
	Retention     RetentionConfig     `json:"retention" yaml:"retention"`
	Connectors    ConnectorsConfig    `json:"connectors" yaml:"connectors"`
	Limits        LimitsConfig        `json:"limits" yaml:"limits"`
	Provenance    ProvenanceConfig    `json:"provenance" yaml:"provenance"`
	MCP           MCPConfig           `json:"mcp" yaml:"mcp"`
	Jobs          JobsConfig          `json:"jobs" yaml:"jobs"`
}

// JobsConfig is about the background jobs of a process that runs them: the targets all and worker (D243).
type JobsConfig struct {
	// StopTimeout is how long running jobs may still finish after the process is told to stop. What is not done by then
	// is given back to the queue and starts again elsewhere.
	StopTimeout time.Duration `json:"stop_timeout" yaml:"stopTimeout"`
	// ParallelReports is how many reports one process reads at once. They are the heavy jobs: each one uses a processor.
	ParallelReports int `json:"parallel_reports" yaml:"parallelReports"`
}

// maxJobStopTimeout is the longest a single job may run (jobs.JobTimeout): waiting longer cannot help.
const maxJobStopTimeout = 30 * time.Minute

// LimitsConfig configures request rate limits and usage quotas (Milestone 3.3, Section 3.4).
type LimitsConfig struct {
	IngestPerHour    int   `json:"ingest_per_hour" yaml:"ingestPerHour"`
	ReportBytes      int64 `json:"report_bytes" yaml:"reportBytes"`
	APIPerSecond     int   `json:"api_per_second" yaml:"apiPerSecond"`
	WebhookPerMinute int   `json:"webhook_per_minute" yaml:"webhookPerMinute"`
}

// RetentionConfig is how long data is kept and how often the sweep runs (docs/16 D53). The days apply where
// no ClusterRetentionPolicy or RetentionPolicy says otherwise (D244). Zero days keeps that kind of data for ever.
type RetentionConfig struct {
	Enabled                bool          `json:"enabled" yaml:"enabled"`
	Interval               time.Duration `json:"interval" yaml:"interval"`
	domain.RetentionPolicy `yaml:",inline"`
}

// AuthConfig holds authentication settings (D6, D3, D8).
type AuthConfig struct {
	OIDC    OIDCSettings    `json:"oidc" yaml:"oidc"`
	Session SessionSettings `json:"session" yaml:"session"`
	// BootstrapAdmin is the break-glass local administrator (D3, doc 14 section 1).
	BootstrapAdmin BootstrapAdminSettings `json:"bootstrap_admin" yaml:"bootstrapAdmin"`

	// BootstrapAdminTokenFile is where the first admin API token is written (0600) when it
	// does not exist yet. It replaces logging the token: a secret in logs is a leak (D3).
	BootstrapAdminTokenFile string `json:"bootstrap_admin_token_file" yaml:"bootstrapAdminTokenFile"`
}

// BootstrapAdminSettings configures the first local administrator, like Argo CD's initial admin.
// It is created once, at first boot, from the password in PasswordFile; if the file does not exist a
// random password is generated into it (0600). Sign-in with it is refused once an identity provider is
// configured unless KeepEnabled is set. Every use is audited and logged as a warning.
type BootstrapAdminSettings struct {
	Username     string `json:"username" yaml:"username"`
	PasswordFile string `json:"password_file" yaml:"passwordFile"`
	Tenant       string `json:"tenant" yaml:"tenant"`
	KeepEnabled  bool   `json:"keep_enabled" yaml:"keepEnabled"`
}

// OIDCSettings is the static identity provider of Phase 1 (D6 auth.oidc.*, D8).
type OIDCSettings struct {
	Issuer           string   `json:"issuer" yaml:"issuer"`
	ClientID         string   `json:"client_id" yaml:"clientId"`
	ClientSecretFile string   `json:"client_secret_file" yaml:"clientSecretFile"`
	Scopes           []string `json:"scopes" yaml:"scopes"`
	GroupsClaim      string   `json:"groups_claim" yaml:"groupsClaim"`
	// RequireEmailVerified refuses logins whose email the IdP does not vouch for (doc 14 section 3).
	RequireEmailVerified bool `json:"require_email_verified" yaml:"requireEmailVerified"`
	// DefaultRole is given on first login when no binding matches: viewer, triager, admin, or empty for no access.
	DefaultRole string `json:"default_role" yaml:"defaultRole"`
	// Bindings grant roles to a person (kind user: email or subject) or a group at tenant scope.
	// They are the Phase 1 form of an AccessBinding; roles are never read straight from the IdP.
	Bindings []BindingSetting `json:"bindings" yaml:"bindings"`
}

// BindingSetting is one role binding (see OIDCSettings.Bindings).
type BindingSetting struct {
	Kind string `json:"kind" yaml:"kind"` // user | group
	Name string `json:"name" yaml:"name"`
	Role string `json:"role" yaml:"role"`
}

// SessionSettings configures browser sessions (doc 14 section 2).
type SessionSettings struct {
	// KeyFile holds a 32-byte key that signs CSRF tokens and seals the login state (D6 auth.session.keyFile).
	KeyFile         string        `json:"key_file" yaml:"keyFile"`
	IdleTimeout     time.Duration `json:"idle_timeout" yaml:"idleTimeout"`
	AbsoluteTimeout time.Duration `json:"absolute_timeout" yaml:"absoluteTimeout"`
}

// UnmarshalYAML reads the D6 shape: server.http.addr, server.ops.addr, server.publicUrl.
func (s *ServerConfig) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		HTTP struct {
			Addr string `yaml:"addr"`
		} `yaml:"http"`
		Ops struct {
			Addr string `yaml:"addr"`
		} `yaml:"ops"`
		PublicURL      string        `yaml:"publicUrl"`
		TrustedProxies []string      `yaml:"trustedProxies"`
		DrainDelay     time.Duration `yaml:"drainDelay"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	if raw.HTTP.Addr != "" {
		s.HTTPAddr = raw.HTTP.Addr
	}
	if raw.Ops.Addr != "" {
		s.OpsAddr = raw.Ops.Addr
	}
	if raw.PublicURL != "" {
		s.PublicURL = raw.PublicURL
	}
	if len(raw.TrustedProxies) > 0 {
		s.TrustedProxies = raw.TrustedProxies
	}
	if raw.DrainDelay != 0 {
		s.DrainDelay = raw.DrainDelay
	}
	return nil
}

type ServerConfig struct {
	HTTPAddr  string `json:"http_addr" yaml:"httpAddr"`
	OpsAddr   string `json:"ops_addr" yaml:"opsAddr"`
	PublicURL string `json:"public_url" yaml:"publicUrl"`
	// TrustedProxies are the CIDRs of the reverse proxies in front of the server (D84). X-Forwarded-For is read only
	// when the direct peer is one of them; otherwise it is ignored, because anyone can send it.
	TrustedProxies []string `json:"trusted_proxies" yaml:"trustedProxies"`
	// DrainDelay is how long the server goes on answering after it is told to stop, while it reports not ready (D217).
	// Kubernetes sends the signal and takes the pod out of the Service at the same time, so requests still arrive for a
	// moment. The chart sets 5s; 0 stops at once.
	DrainDelay time.Duration `json:"drain_delay" yaml:"drainDelay"`
}

// maxDrainDelay leaves the 10 s in which open requests finish inside Kubernetes' default grace period of 30 s.
const maxDrainDelay = 15 * time.Second

type DatabaseConfig struct {
	URL       string `json:"url" yaml:"url"`
	DirectURL string `json:"direct_url" yaml:"directUrl"`
	// MigrateURL connects as rampart_owner and is used only by migrations (D4).
	MigrateURL string `json:"migrate_url" yaml:"migrateUrl"`
	// SystemURL connects as rampart_system (BYPASSRLS): tenant bootstrap, feeds, maintenance (D4).
	SystemURL   string `json:"system_url" yaml:"systemUrl"`
	ReadURL     string `json:"read_url" yaml:"readUrl"`
	AutoMigrate bool   `json:"auto_migrate" yaml:"autoMigrate"`
	// MaxConns is how many connections one process may hold open as rampart_app, SystemMaxConns as rampart_system. What is
	// in front of the database (PostgreSQL's max_connections, a PgBouncer pool) must allow both, for every process (D257).
	MaxConns       int `json:"max_conns" yaml:"maxConns"`
	SystemMaxConns int `json:"system_max_conns" yaml:"systemMaxConns"`
}

// The background work holds a connection of the system role for each lock it has while it uses another to do the work, and
// there are eleven such jobs. With fewer connections than that, all of them can wait for one that none gives back.
const (
	minConns       = 5
	minSystemConns = 12
	maxConns       = 500
)

type ObjectStorageConfig struct {
	Endpoint         string `json:"endpoint" yaml:"endpoint"`
	ExternalEndpoint string `json:"external_endpoint" yaml:"externalEndpoint"`
	Region           string `json:"region" yaml:"region"`
	BucketRaw        string `json:"bucket_raw" yaml:"bucketRaw"`
	BucketExports    string `json:"bucket_exports" yaml:"bucketExports"`
	AccessKeyFile    string `json:"access_key_file" yaml:"accessKeyFile"`
	SecretKeyFile    string `json:"secret_key_file" yaml:"secretKeyFile"`
	UsePathStyle     bool   `json:"use_path_style" yaml:"usePathStyle"`
}

// FeedsConfig controls threat-intelligence sync (KEV, EPSS, OSV; D19). Needs database.systemUrl, because
// the global tables are written by rampart_system. Every URL can point at an internal mirror.
type FeedsConfig struct {
	Enabled       bool          `json:"enabled" yaml:"enabled"`
	Interval      time.Duration `json:"interval" yaml:"interval"`
	KEVURL        string        `json:"kev_url" yaml:"kevUrl"`
	EPSSURL       string        `json:"epss_url" yaml:"epssUrl"`
	OSVBaseURL    string        `json:"osv_base_url" yaml:"osvBaseUrl"`
	OSVEcosystems []string      `json:"osv_ecosystems" yaml:"osvEcosystems"`
	// NVD CVE API 2.0 (D86): on by default; the key file raises NIST's rate limit; the URL can be a mirror.
	NVDURL        string `json:"nvd_url" yaml:"nvdUrl"`
	NVDAPIKeyFile string `json:"nvd_api_key_file" yaml:"nvdApiKeyFile"`
	NVDDisabled   bool   `json:"nvd_disabled" yaml:"nvdDisabled"`
	// WaitForResource is how long the first sync waits for a ClusterFeed to be there. The chart sets it when it creates
	// one: on a new installation the operator reads it a moment after the server starts (D257).
	WaitForResource time.Duration `json:"wait_for_resource" yaml:"waitForResource"`
}

type IngestConfig struct {
	MaxReportBytes int64 `json:"max_report_bytes" yaml:"maxReportBytes"`
	BatchRows      int   `json:"batch_rows" yaml:"batchRows"`
}

// AnalysisConfig sets how the analyzers run on SBOMs (docs/16 D143). The defaults are Dependency-Track's.
type AnalysisConfig struct {
	// Enabled starts an analysis when an SBOM is uploaded or asked for, and the sweep that repeats them. Off, an analyzer is listed and can
	// be tested, and nothing runs it.
	Enabled bool `json:"enabled" yaml:"enabled"`
	// MaxAge is how long an analysis stands before the sweep asks the analyzer again. An SBOMAnalyzer with a schedule follows it instead.
	MaxAge time.Duration `json:"max_age" yaml:"maxAge"`
	// MaxInFlight is how many analyses may be queued or running at once, in every tenant.
	MaxInFlight int `json:"max_in_flight" yaml:"maxInFlight"`
	// ManualCooldown is the minimum time between manual analyses of the same application.
	ManualCooldown time.Duration `json:"manual_cooldown" yaml:"manualCooldown"`
	// VersionComparison is how the built-in matcher compares versions (docs/54 W1, D157): legacy (the old comparator), shadow (decide
	// with the old one and report where OSV's per-ecosystem comparator disagrees; the default of this release) or ecosystem.
	VersionComparison string `json:"version_comparison" yaml:"versionComparison"`
}

type TelemetryConfig struct {
	OTLPEndpoint string `json:"otlp_endpoint" yaml:"otlpEndpoint"`
	LogLevel     string `json:"log_level" yaml:"logLevel"`
	LogFormat    string `json:"log_format" yaml:"logFormat"`
}

type OperatorConfig struct {
	Mode string `json:"mode" yaml:"mode"` // auto | on | off (D6)
	// Kubeconfig is an explicit kubeconfig file. In "auto" mode the operator starts only in-cluster
	// or with this set; it never reads ~/.kube/config or $KUBECONFIG, so a developer laptop never
	// starts reconciling a real cluster by accident (D3).
	Kubeconfig string `json:"kubeconfig" yaml:"kubeconfig"`
	// ServiceAccount, Namespace and SecretReaderClusterRole describe the operator's own identity for
	// the per-tenant secret-reader binding (D1). Namespace also holds the leader-election Lease.
	ServiceAccount          string `json:"service_account" yaml:"serviceAccount"`
	Namespace               string `json:"namespace" yaml:"namespace"`
	SecretReaderClusterRole string `json:"secret_reader_cluster_role" yaml:"secretReaderClusterRole"`
}

// ProvenanceConfig holds the roots of trust for SLSA build provenance (G3, D194).
type ProvenanceConfig struct {
	// TrustedRootsFile holds Sigstore trusted roots as JSON lines, as "gh attestation trusted-root" prints them. Empty:
	// provenance cannot be verified, and an upload is refused with 503.
	TrustedRootsFile string `json:"trusted_roots_file" yaml:"trustedRootsFile"`
}

// MCPConfig lets AI assistants connect to this server over the Model Context Protocol (D242).
type MCPConfig struct {
	// Enabled serves /mcp and the pages with which a person agrees. Off: neither is there. `rampart mcp` uses the API and works either way.
	Enabled bool `json:"enabled" yaml:"enabled"`
	// ClientDocuments reads the document of an assistant that names itself by a URL. Turn it off where the server has no way out: assistants
	// then register themselves here.
	ClientDocuments bool `json:"client_documents" yaml:"clientDocuments"`
}

// ConnectorsConfig holds platform-level connector settings, including SSRF allowlists for internal integrations (D69).
type ConnectorsConfig struct {
	SSRFAllowlist SSRFAllowlistConfig `json:"ssrf_allowlist" yaml:"ssrfAllowlist"`
}

// SSRFAllowlistConfig configures platform network ranges and hosts allowed for connectors (e.g. an in-cluster tracker on .svc:8080).
type SSRFAllowlistConfig struct {
	CIDRs             []string `json:"cidrs" yaml:"cidrs"`
	Hosts             []string `json:"hosts" yaml:"hosts"`
	AllowInternalHTTP bool     `json:"allow_internal_http" yaml:"allowInternalHttp"`
	// Tenants and ConnectorTypes scope the exception (D77): tenant ids (Tenant.status.tenantId) or "*",
	// connector types (jira, webhook, …) or "*". Both are required when anything is allowed.
	Tenants        []string `json:"tenants" yaml:"tenants"`
	ConnectorTypes []string `json:"connector_types" yaml:"connectorTypes"`
}

// scopeableConnectorTypes are the connector types that make outbound calls and may be named in the scope.
var scopeableConnectorTypes = map[string]bool{
	string(domain.ConnectorTypeJira): true, string(domain.ConnectorTypeGitHub): true,
	string(domain.ConnectorTypeExternalTracker): true, string(domain.ConnectorTypePackageRegistry): true,
	string(domain.ConnectorTypeSlack): true, string(domain.ConnectorTypeTeams): true,
	string(domain.ConnectorTypeEmail): true, string(domain.ConnectorTypeWebhook): true,
}

// ToPlatformSSRFAllowlist converts SSRFAllowlistConfig to domain.PlatformSSRFAllowlist.
// It returns an error if any CIDR is malformed, if any host pattern is "*", or if an allowlist that grants
// something does not say which tenants and connector types it is for (D77): an unscoped exception would
// open the internal network to every tenant's connectors, so it is refused rather than guessed.
func (c *SSRFAllowlistConfig) ToPlatformSSRFAllowlist() (*domain.PlatformSSRFAllowlist, error) {
	if c == nil || (len(c.CIDRs) == 0 && len(c.Hosts) == 0 && !c.AllowInternalHTTP) {
		return nil, nil
	}
	for _, h := range c.Hosts {
		trimmed := strings.TrimSpace(h)
		if trimmed == "*" {
			return nil, fmt.Errorf("ssrf allowlist: wildcard '*' is not allowed (all hosts permitted is insecure)")
		}
	}
	tenants := cleanList(c.Tenants)
	types := cleanList(c.ConnectorTypes)
	if len(tenants) == 0 || len(types) == 0 {
		return nil, fmt.Errorf("ssrf allowlist: tenants and connectorTypes are required (tenant ids or \"*\", connector types or \"*\"); an exception that names no scope would apply to every tenant (D77)")
	}
	for _, t := range tenants {
		if t == "*" {
			continue
		}
		if _, err := uuid.Parse(t); err != nil {
			return nil, fmt.Errorf("ssrf allowlist: tenant %q is not a tenant id (use Tenant.status.tenantId) or \"*\"", t)
		}
	}
	for _, ct := range types {
		if ct != "*" && !scopeableConnectorTypes[ct] {
			return nil, fmt.Errorf("ssrf allowlist: unknown connector type %q", ct)
		}
	}
	out := &domain.PlatformSSRFAllowlist{
		AllowedHosts:      c.Hosts,
		AllowInternalHTTP: c.AllowInternalHTTP,
		Tenants:           tenants,
		ConnectorTypes:    types,
	}
	for _, cidr := range c.CIDRs {
		trimmed := strings.TrimSpace(cidr)
		if trimmed == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("ssrf allowlist: invalid CIDR %q: %w", trimmed, err)
		}
		out.AllowedCIDRs = append(out.AllowedCIDRs, ipNet)
	}
	return out, nil
}

// DefaultConfig provides standard normative defaults.
func DefaultConfig() *Config {
	return &Config{
		Target: "all",
		Server: ServerConfig{
			HTTPAddr: ":8080",
			OpsAddr:  ":9090", // Ops port per D6 (never exposed externally)
		},
		Database: DatabaseConfig{
			AutoMigrate:    true,
			MaxConns:       15,
			SystemMaxConns: 15,
		},
		ObjectStorage: ObjectStorageConfig{
			BucketRaw:     "rampart-raw-reports",
			BucketExports: "rampart-exports",
			Region:        "us-east-1",
			UsePathStyle:  true,
		},
		Jobs:      JobsConfig{StopTimeout: 10 * time.Second, ParallelReports: 20}, // inside Kubernetes' default grace period, together with the drain
		Feeds:     FeedsConfig{Interval: 6 * time.Hour},
		Retention: RetentionConfig{Enabled: true, Interval: 6 * time.Hour, RetentionPolicy: domain.DefaultRetentionPolicy()},
		Ingest: IngestConfig{
			MaxReportBytes: 536870912, // 512 MiB per D6
			BatchRows:      5000,      // 5 000 rows per transaction per D2
		},
		Analysis: AnalysisConfig{Enabled: true, MaxAge: 24 * time.Hour, MaxInFlight: 50, ManualCooldown: 5 * time.Minute, VersionComparison: "ecosystem"},
		Telemetry: TelemetryConfig{
			LogLevel:  "info",
			LogFormat: "json",
		},
		Operator: OperatorConfig{
			Mode: "auto",
		},
		Auth: AuthConfig{
			OIDC:           OIDCSettings{RequireEmailVerified: true, DefaultRole: "viewer", GroupsClaim: "groups"},
			Session:        SessionSettings{IdleTimeout: 8 * time.Hour, AbsoluteTimeout: 24 * time.Hour},
			BootstrapAdmin: BootstrapAdminSettings{Username: "admin", Tenant: "default"},
		},
		MCP: MCPConfig{ClientDocuments: true},
		Limits: LimitsConfig{
			IngestPerHour:    1000,
			ReportBytes:      52428800, // 50 MiB
			APIPerSecond:     50,
			WebhookPerMinute: 60,
		},
	}
}

// Load loads configuration with precedence: Flags > Environment Variables > Config File > Defaults (D6).
func Load(args []string) (*Config, error) {
	cfg := DefaultConfig()

	// 1. Load config file (/etc/rampart/config.yaml or RAMPART_CONFIG_FILE)
	if err := loadConfigFile(cfg); err != nil {
		return nil, err
	}

	// 2. Apply environment variables
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}

	// 3. Parse command-line flags
	fs := flag.NewFlagSet("rampart", flag.ContinueOnError)

	targetFlag := fs.String("target", cfg.Target, "What this process runs, separated by commas: "+targetNames)
	httpAddrFlag := fs.String("http-addr", cfg.Server.HTTPAddr, "HTTP listener address (:8080)")
	opsAddrFlag := fs.String("ops-addr", cfg.Server.OpsAddr, "Ops listener address (:9090 for :healthz, :readyz, :metrics)")
	// Register database URL flags with empty defaults so --help / invalid-flag usage output never leaks credentials from env or YAML.
	dbURLFlag := fs.String("db-url", "", "PostgreSQL pooled URL (overrides config/env)")
	dbDirectURLFlag := fs.String("db-direct-url", "", "PostgreSQL direct URL for River/NOTIFY (overrides config/env)")
	dbMigrateURLFlag := fs.String("db-migrate-url", "", "PostgreSQL URL of rampart_owner, used only for migrations (overrides config/env)")
	dbSystemURLFlag := fs.String("db-system-url", "", "PostgreSQL URL of rampart_system, used for tenant bootstrap and maintenance (overrides config/env)")
	logLevelFlag := fs.String("log-level", cfg.Telemetry.LogLevel, "Log level: debug, info, warn, error")
	logFormatFlag := fs.String("log-format", cfg.Telemetry.LogFormat, "Log format: json or text")
	operatorModeFlag := fs.String("operator", cfg.Operator.Mode, "Operator mode: auto, on, off")
	kubeconfigFlag := fs.String("kubeconfig", cfg.Operator.Kubeconfig, "Explicit kubeconfig for the operator (never read implicitly)")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil, flag.ErrHelp
		}
		return nil, fmt.Errorf("config: parsing flags failed: %w", err)
	}

	if *targetFlag != "" {
		cfg.Target = *targetFlag
	}
	if *httpAddrFlag != "" {
		cfg.Server.HTTPAddr = *httpAddrFlag
	}
	if *opsAddrFlag != "" {
		cfg.Server.OpsAddr = *opsAddrFlag
	}
	if *dbURLFlag != "" {
		cfg.Database.URL = *dbURLFlag
	}
	if *dbDirectURLFlag != "" {
		cfg.Database.DirectURL = *dbDirectURLFlag
	}
	if *dbMigrateURLFlag != "" {
		cfg.Database.MigrateURL = *dbMigrateURLFlag
	}
	if *dbSystemURLFlag != "" {
		cfg.Database.SystemURL = *dbSystemURLFlag
	}
	if *logLevelFlag != "" {
		cfg.Telemetry.LogLevel = *logLevelFlag
	}
	if *logFormatFlag != "" {
		cfg.Telemetry.LogFormat = *logFormatFlag
	}
	if *kubeconfigFlag != "" {
		cfg.Operator.Kubeconfig = *kubeconfigFlag
	}
	if *operatorModeFlag != "" {
		cfg.Operator.Mode = *operatorModeFlag
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// validTargets are the targets that exist. A name that the code does nothing for is refused: a process that was told to be
// a "parser" and is none would look healthy and leave the work undone (D243).
var validTargets = map[string]bool{
	"all":            true,
	"ingest-gateway": true,
	"query-api":      true,
	"web-ui":         true,
	"operator":       true,
	"collector":      true,
	"worker":         true,
}

const targetNames = "all, ingest-gateway, query-api, web-ui, operator, collector, worker"

// Targets are the names in Target, without spaces and empty items.
func (c *Config) Targets() []string {
	var out []string
	for _, item := range strings.Split(c.Target, ",") {
		if name := strings.TrimSpace(item); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// Validate checks configuration sanity.
func (c *Config) Validate() error {
	if c.Target == "" {
		return fmt.Errorf("config: target cannot be empty")
	}

	names := c.Targets()
	if len(names) == 0 {
		return fmt.Errorf("config: target names nothing to run; choose from %s", targetNames)
	}
	for _, name := range names {
		if !validTargets[name] {
			return fmt.Errorf("config: invalid target %q; the targets are %s", name, targetNames)
		}
	}
	if c.Jobs.StopTimeout <= 0 || c.Jobs.StopTimeout > maxJobStopTimeout {
		return fmt.Errorf("config: jobs.stopTimeout must be more than 0 and at most %s, got %s", maxJobStopTimeout, c.Jobs.StopTimeout)
	}
	if c.Jobs.ParallelReports < 1 || c.Jobs.ParallelReports > 100 {
		return fmt.Errorf("config: jobs.parallelReports must be from 1 to 100, got %d", c.Jobs.ParallelReports)
	}

	if n := c.Database.MaxConns; n < minConns || n > maxConns {
		return fmt.Errorf("config: database.maxConns must be from %d to %d, got %d", minConns, maxConns, n)
	}
	if n := c.Database.SystemMaxConns; n < minSystemConns || n > maxConns {
		return fmt.Errorf("config: database.systemMaxConns must be from %d to %d, got %d", minSystemConns, maxConns, n)
	}
	if c.Feeds.WaitForResource < 0 || c.Feeds.WaitForResource > 30*time.Minute {
		return fmt.Errorf("config: feeds.waitForResource must be from 0 to 30m, got %s", c.Feeds.WaitForResource)
	}

	if c.Server.HTTPAddr == "" {
		return fmt.Errorf("config: server.http.addr cannot be empty")
	}
	if c.Server.OpsAddr == "" {
		return fmt.Errorf("config: server.ops.addr cannot be empty")
	}
	if c.Server.DrainDelay < 0 || c.Server.DrainDelay > maxDrainDelay {
		return fmt.Errorf("config: server.drainDelay must be from 0 to %s, got %s", maxDrainDelay, c.Server.DrainDelay)
	}
	if err := c.Auth.validate(c.Server.PublicURL); err != nil {
		return err
	}
	if c.Ingest.BatchRows <= 0 {
		return fmt.Errorf("config: ingest.batch_rows must be greater than zero")
	}
	if c.Ingest.MaxReportBytes <= 0 {
		return fmt.Errorf("config: ingest.max_report_bytes must be greater than zero")
	}
	if c.Analysis.MaxAge < time.Minute {
		return fmt.Errorf("config: analysis.max_age must be at least one minute")
	}
	if c.Analysis.MaxInFlight < 1 {
		return fmt.Errorf("config: analysis.max_in_flight must be at least 1")
	}
	if c.Analysis.ManualCooldown < 0 {
		return fmt.Errorf("config: analysis.manual_cooldown cannot be negative")
	}
	switch c.Analysis.VersionComparison {
	case "", "legacy", "shadow", "ecosystem":
	default:
		return fmt.Errorf("config: analysis.version_comparison %q: want legacy, shadow or ecosystem", c.Analysis.VersionComparison)
	}
	if c.Limits.IngestPerHour < 0 {
		return fmt.Errorf("config: limits.ingest_per_hour cannot be negative")
	}
	if c.Limits.ReportBytes < 0 {
		return fmt.Errorf("config: limits.report_bytes cannot be negative")
	}
	if c.Limits.APIPerSecond < 0 {
		return fmt.Errorf("config: limits.api_per_second cannot be negative")
	}
	if c.Limits.WebhookPerMinute < 0 {
		return fmt.Errorf("config: limits.webhook_per_minute cannot be negative")
	}
	if c.Retention.Enabled {
		if c.Retention.Interval < time.Minute {
			return fmt.Errorf("config: retention.interval must be at least one minute")
		}
		if err := c.Retention.Validate(); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	for _, cidr := range c.Server.TrustedProxies {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("config: server.trustedProxies: %q is not a CIDR", cidr)
		}
	}
	if _, err := c.Connectors.SSRFAllowlist.ToPlatformSSRFAllowlist(); err != nil {
		return fmt.Errorf("config: connectors: %w", err)
	}
	return nil
}

func loadConfigFile(cfg *Config) error {
	filePath := "/etc/rampart/config.yaml"
	explicit := false
	if envPath := os.Getenv("RAMPART_CONFIG_FILE"); envPath != "" {
		filePath = envPath
		explicit = true
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("config: reading %s: %w", filePath, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return fmt.Errorf("config: parsing %s: %w", filePath, err)
	}
	return nil
}

func applyEnv(cfg *Config) error {
	get := func(key string) string {
		return os.Getenv("RAMPART_" + key)
	}

	if v := get("TARGET"); v != "" {
		cfg.Target = v
	}
	if v := get("SERVER_HTTP_ADDR"); v != "" {
		cfg.Server.HTTPAddr = v
	}
	if v := get("SERVER_OPS_ADDR"); v != "" {
		cfg.Server.OpsAddr = v
	}
	if v := get("SERVER_TRUSTED_PROXIES"); v != "" {
		cfg.Server.TrustedProxies = splitList(v)
	}
	if v := get("SERVER_DRAIN_DELAY"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Server.DrainDelay = d
		}
	}
	if v := get("JOBS_STOP_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Jobs.StopTimeout = d
		}
	}
	if v := get("JOBS_PARALLEL_REPORTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Jobs.ParallelReports = n
		}
	}
	if v := get("SERVER_PUBLIC_URL"); v != "" {
		cfg.Server.PublicURL = v
	}
	if v := get("DATABASE_URL"); v != "" {
		cfg.Database.URL = v
	}
	if v := get("DATABASE_DIRECT_URL"); v != "" {
		cfg.Database.DirectURL = v
	}
	if v := get("DATABASE_MIGRATE_URL"); v != "" {
		cfg.Database.MigrateURL = v
	}
	if v := get("DATABASE_SYSTEM_URL"); v != "" {
		cfg.Database.SystemURL = v
	}
	if v := get("DATABASE_MAX_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Database.MaxConns = n
		}
	}
	if v := get("DATABASE_SYSTEM_MAX_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Database.SystemMaxConns = n
		}
	}
	if v := get("AUTH_OIDC_ISSUER"); v != "" {
		cfg.Auth.OIDC.Issuer = v
	}
	if v := get("AUTH_OIDC_CLIENT_ID"); v != "" {
		cfg.Auth.OIDC.ClientID = v
	}
	if v := get("AUTH_OIDC_CLIENT_SECRET_FILE"); v != "" {
		cfg.Auth.OIDC.ClientSecretFile = v
	}
	if v := get("AUTH_OIDC_SCOPES"); v != "" {
		cfg.Auth.OIDC.Scopes = splitList(v)
	}
	if v := get("AUTH_OIDC_GROUPS_CLAIM"); v != "" {
		cfg.Auth.OIDC.GroupsClaim = v
	}
	if v := get("AUTH_OIDC_DEFAULT_ROLE"); v != "" {
		cfg.Auth.OIDC.DefaultRole = v
	}
	if v := get("AUTH_OIDC_REQUIRE_EMAIL_VERIFIED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_AUTH_OIDC_REQUIRE_EMAIL_VERIFIED=%q is not a valid boolean", v)
		}
		cfg.Auth.OIDC.RequireEmailVerified = b
	}
	if v := get("AUTH_OIDC_BINDINGS"); v != "" { // user:alice@example.com=admin,group:sec=triager
		cfg.Auth.OIDC.Bindings = parseBindings(v)
	}
	if v := get("AUTH_SESSION_KEY_FILE"); v != "" {
		cfg.Auth.Session.KeyFile = v
	}
	if v := get("AUTH_SESSION_IDLE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Auth.Session.IdleTimeout = d
		}
	}
	if v := get("AUTH_SESSION_ABSOLUTE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Auth.Session.AbsoluteTimeout = d
		}
	}
	if v := get("AUTH_BOOTSTRAP_ADMIN_USERNAME"); v != "" {
		cfg.Auth.BootstrapAdmin.Username = v
	}
	if v := get("AUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE"); v != "" {
		cfg.Auth.BootstrapAdmin.PasswordFile = v
	}
	if v := get("AUTH_BOOTSTRAP_ADMIN_TENANT"); v != "" {
		cfg.Auth.BootstrapAdmin.Tenant = v
	}
	if v := get("AUTH_BOOTSTRAP_ADMIN_KEEP_ENABLED"); v != "" {
		cfg.Auth.BootstrapAdmin.KeepEnabled = strings.ToLower(v) == "true" || v == "1"
	}
	if v := get("AUTH_BOOTSTRAP_ADMIN_TOKEN_FILE"); v != "" {
		cfg.Auth.BootstrapAdminTokenFile = v
	}
	if v := get("DATABASE_READ_URL"); v != "" {
		cfg.Database.ReadURL = v
	}
	if v := get("DATABASE_AUTO_MIGRATE"); v != "" {
		cfg.Database.AutoMigrate = strings.ToLower(v) == "true" || v == "1"
	}
	if v := get("OBJECT_STORAGE_ENDPOINT"); v != "" {
		cfg.ObjectStorage.Endpoint = v
	}
	if v := get("OBJECT_STORAGE_EXTERNAL_ENDPOINT"); v != "" {
		cfg.ObjectStorage.ExternalEndpoint = v
	}
	if v := get("OBJECT_STORAGE_REGION"); v != "" {
		cfg.ObjectStorage.Region = v
	}
	if v := get("OBJECT_STORAGE_ACCESS_KEY_FILE"); v != "" {
		cfg.ObjectStorage.AccessKeyFile = v
	}
	if v := get("OBJECT_STORAGE_SECRET_KEY_FILE"); v != "" {
		cfg.ObjectStorage.SecretKeyFile = v
	}
	if v := get("OBJECT_STORAGE_USE_PATH_STYLE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_OBJECT_STORAGE_USE_PATH_STYLE=%q is not a valid boolean", v)
		}
		cfg.ObjectStorage.UsePathStyle = b
	}
	if v := get("OBJECT_STORAGE_BUCKET_RAW"); v != "" {
		cfg.ObjectStorage.BucketRaw = v
	}
	if v := get("FEEDS_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_FEEDS_ENABLED=%q is not a valid boolean", v)
		}
		cfg.Feeds.Enabled = b
	}
	if v := get("FEEDS_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.Feeds.Interval = d
		}
	}
	if v := get("FEEDS_WAIT_FOR_RESOURCE"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Feeds.WaitForResource = d
		}
	}
	if v := get("FEEDS_KEV_URL"); v != "" {
		cfg.Feeds.KEVURL = v
	}
	if v := get("FEEDS_EPSS_URL"); v != "" {
		cfg.Feeds.EPSSURL = v
	}
	if v := get("FEEDS_OSV_BASE_URL"); v != "" {
		cfg.Feeds.OSVBaseURL = v
	}
	if v := get("FEEDS_NVD_URL"); v != "" {
		cfg.Feeds.NVDURL = v
	}
	if v := get("FEEDS_NVD_API_KEY_FILE"); v != "" {
		cfg.Feeds.NVDAPIKeyFile = v
	}
	if v := get("FEEDS_NVD_DISABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_FEEDS_NVD_DISABLED=%q is not a valid boolean", v)
		}
		cfg.Feeds.NVDDisabled = b
	}
	if v := get("FEEDS_OSV_ECOSYSTEMS"); v != "" {
		cfg.Feeds.OSVEcosystems = nil
		for _, e := range strings.Split(v, ",") {
			if e = strings.TrimSpace(e); e != "" {
				cfg.Feeds.OSVEcosystems = append(cfg.Feeds.OSVEcosystems, e)
			}
		}
	}
	if v := get("RETENTION_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_RETENTION_ENABLED=%q is not a valid boolean", v)
		}
		cfg.Retention.Enabled = b
	}
	if v := get("RETENTION_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Retention.Interval = d
		}
	}
	for key, dst := range map[string]*int{
		"RETENTION_OCCURRENCES_DAYS":       &cfg.Retention.OccurrencesDays,
		"RETENTION_RAW_REPORTS_DAYS":       &cfg.Retention.RawReportsDays,
		"RETENTION_SECRET_REPORTS_DAYS":    &cfg.Retention.SecretReportsDays,
		"RETENTION_RESOLVED_FINDINGS_DAYS": &cfg.Retention.ResolvedFindingsDays,
		"RETENTION_EVENTS_DAYS":            &cfg.Retention.EventsDays,
		"RETENTION_AUDIT_DAYS":             &cfg.Retention.AuditDays,
		"RETENTION_RUN_RESULTS_DAYS":       &cfg.Retention.RunResultsDays,
		"RETENTION_SBOMS_KEEP_PER_TRACK":   &cfg.Retention.SBOMs.KeepPerTrack,
		"RETENTION_SBOMS_MAX_AGE_DAYS":     &cfg.Retention.SBOMs.MaxAgeDays,
	} {
		if v := get(key); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			} else {
				*dst = -1 // refused by Validate with the key's name, rather than silently kept at the default
			}
		}
	}
	if v := get("INGEST_MAX_REPORT_BYTES"); v != "" {
		if val, err := strconv.ParseInt(v, 10, 64); err == nil {
			cfg.Ingest.MaxReportBytes = val
		}
	}
	if v := get("INGEST_BATCH_ROWS"); v != "" {
		if val, err := strconv.Atoi(v); err == nil {
			cfg.Ingest.BatchRows = val
		}
	}
	if v := get("ANALYSIS_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_ANALYSIS_ENABLED=%q is not a valid boolean", v)
		}
		cfg.Analysis.Enabled = b
	}
	if v := get("ANALYSIS_MAX_AGE"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Analysis.MaxAge = d
		} else {
			cfg.Analysis.MaxAge = 0 // refused by Validate with the key's name, rather than silently kept at the default
		}
	}
	if v := get("ANALYSIS_MAX_IN_FLIGHT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Analysis.MaxInFlight = n
		} else {
			cfg.Analysis.MaxInFlight = -1
		}
	}
	if v := get("ANALYSIS_VERSION_COMPARISON"); v != "" {
		cfg.Analysis.VersionComparison = strings.ToLower(strings.TrimSpace(v))
	}
	// Support both RAMPART_LOG_LEVEL and RAMPART_TELEMETRY_LOG_LEVEL
	if v := get("LOG_LEVEL"); v != "" {
		cfg.Telemetry.LogLevel = v
	}
	if v := get("TELEMETRY_OTLP_ENDPOINT"); v != "" {
		cfg.Telemetry.OTLPEndpoint = v
	}
	if v := get("TELEMETRY_LOG_LEVEL"); v != "" {
		cfg.Telemetry.LogLevel = v
	}
	if v := get("LOG_FORMAT"); v != "" {
		cfg.Telemetry.LogFormat = v
	}
	if v := get("TELEMETRY_LOG_FORMAT"); v != "" {
		cfg.Telemetry.LogFormat = v
	}
	if v := get("OPERATOR_KUBECONFIG"); v != "" {
		cfg.Operator.Kubeconfig = v
	}
	if v := get("OPERATOR_SERVICE_ACCOUNT"); v != "" {
		cfg.Operator.ServiceAccount = v
	}
	if v := get("OPERATOR_NAMESPACE"); v != "" {
		cfg.Operator.Namespace = v
	}
	if v := get("OPERATOR_SECRET_READER_CLUSTER_ROLE"); v != "" {
		cfg.Operator.SecretReaderClusterRole = v
	}
	if v := get("OPERATOR_MODE"); v != "" {
		cfg.Operator.Mode = v
	}
	if v := get("PROVENANCE_TRUSTED_ROOTS_FILE"); v != "" {
		cfg.Provenance.TrustedRootsFile = v
	}
	if v := get("MCP_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_MCP_ENABLED=%q is not a valid boolean", v)
		}
		cfg.MCP.Enabled = b
	}
	if v := get("MCP_CLIENT_DOCUMENTS"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_MCP_CLIENT_DOCUMENTS=%q is not a valid boolean", v)
		}
		cfg.MCP.ClientDocuments = b
	}
	if v := get("CONNECTORS_SSRF_ALLOWLIST_CIDRS"); v != "" {
		cfg.Connectors.SSRFAllowlist.CIDRs = splitList(v)
	}
	if v := get("CONNECTORS_SSRF_ALLOWLIST_HOSTS"); v != "" {
		cfg.Connectors.SSRFAllowlist.Hosts = splitList(v)
	}
	if v := get("CONNECTORS_SSRF_ALLOWLIST_ALLOW_INTERNAL_HTTP"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: RAMPART_CONNECTORS_SSRF_ALLOWLIST_ALLOW_INTERNAL_HTTP=%q is not a valid boolean", v)
		}
		cfg.Connectors.SSRFAllowlist.AllowInternalHTTP = b
	}
	if v := get("CONNECTORS_SSRF_ALLOWLIST_TENANTS"); v != "" {
		cfg.Connectors.SSRFAllowlist.Tenants = splitList(v)
	}
	if v := get("CONNECTORS_SSRF_ALLOWLIST_CONNECTOR_TYPES"); v != "" {
		cfg.Connectors.SSRFAllowlist.ConnectorTypes = splitList(v)
	}
	if v := get("LIMITS_INGEST_PER_HOUR"); v != "" {
		if val, err := strconv.Atoi(v); err == nil {
			cfg.Limits.IngestPerHour = val
		}
	}
	if v := get("LIMITS_REPORT_BYTES"); v != "" {
		if val, err := strconv.ParseInt(v, 10, 64); err == nil {
			cfg.Limits.ReportBytes = val
		}
	}
	if v := get("LIMITS_API_PER_SECOND"); v != "" {
		if val, err := strconv.Atoi(v); err == nil {
			cfg.Limits.APIPerSecond = val
		}
	}
	if v := get("LIMITS_WEBHOOK_PER_MINUTE"); v != "" {
		if val, err := strconv.Atoi(v); err == nil {
			cfg.Limits.WebhookPerMinute = val
		}
	}
	return nil
}

// cleanList trims each entry and drops the empty ones.
func cleanList(in []string) []string {
	var out []string
	for _, p := range in {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseBindings reads "kind:name=role,kind:name=role".
func parseBindings(v string) []BindingSetting {
	var out []BindingSetting
	for _, item := range splitList(v) {
		left, role, ok := strings.Cut(item, "=")
		kind, name, ok2 := strings.Cut(left, ":")
		if ok && ok2 {
			out = append(out, BindingSetting{Kind: kind, Name: name, Role: role})
		}
	}
	return out
}

func (a AuthConfig) validate(publicURL string) error {
	switch a.OIDC.DefaultRole {
	case "", "viewer", "triager", "maintainer", "owner", "admin":
	default:
		return fmt.Errorf("config: auth.oidc.defaultRole must be viewer, triager, maintainer, owner, admin or empty, got %q", a.OIDC.DefaultRole)
	}
	for _, b := range a.OIDC.Bindings {
		if (b.Kind != "user" && b.Kind != "group") || b.Name == "" || (b.Role != "viewer" && b.Role != "triager" && b.Role != "maintainer" && b.Role != "owner" && b.Role != "admin") {
			return fmt.Errorf("config: invalid auth.oidc binding %+v", b)
		}
	}
	if ba := a.BootstrapAdmin; ba.PasswordFile != "" {
		switch {
		case ba.Username == "" || len(ba.Username) > 100:
			return fmt.Errorf("config: auth.bootstrapAdmin.username must be 1 to 100 characters")
		case a.Session.KeyFile == "":
			return fmt.Errorf("config: auth.session.keyFile is required when auth.bootstrapAdmin.passwordFile is set (it signs sessions)")
		}
	}
	if a.OIDC.Issuer == "" {
		return nil
	}
	switch {
	case a.OIDC.ClientID == "":
		return fmt.Errorf("config: auth.oidc.clientId is required when auth.oidc.issuer is set")
	case a.Session.KeyFile == "":
		return fmt.Errorf("config: auth.session.keyFile is required when auth.oidc.issuer is set")
	case publicURL == "":
		return fmt.Errorf("config: server.publicUrl is required when auth.oidc.issuer is set (it builds the redirect URI)")
	}
	return nil
}
