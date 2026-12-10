package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration structure mapped from `outpost.yaml`.
//
// Used by internal/daemon (at startup and live reload via a `func() *Config`
// provider), internal/preflight (pre-boot security checks), internal/cli
// commands (`init`, `client`, `policy`, `secret`, `tofu`, `doctor`, `audit`,
// `preflight`), and runtime pipeline stages (`ingress`, `interceptor`,
// `ratelimit`, `inspector`, `taint`, `session`, `dlp`, `hitl`, `multiplexer`).
//
// Note: [Load] guarantees `Upstreams` and `Policies` are non-nil maps, while
// path fields remain unexpanded until passed through [ExpandPath] by callers.
type Config struct {
	Server        ServerConfig              `yaml:"server"`
	Secrets       SecretsConfig             `yaml:"secrets"`
	Auth          AuthConfig                `yaml:"auth"`
	Upstreams     map[string]UpstreamConfig `yaml:"upstreams"`
	Policies      map[string]PolicyProfile  `yaml:"policies"`
	Observability ObservabilityConfig       `yaml:"observability"`
	Security      SecurityConfig            `yaml:"security,omitempty"`
}

// ServerConfig configures Outpost's Streamable HTTP MCP ingress listener and
// local Unix admin control socket.
//
// Used by internal/ingress (`HTTPHandler` host/origin validation, request size
// ceiling, and session enforcement), internal/daemon (binding the HTTP server
// and control socket), and internal/preflight.
//
// Security note: if `Listen` binds to a non-loopback address (anything other
// than `127.0.0.1`, `localhost`, or `::1`) without at least one entry in
// `AllowedHosts`, `internal/preflight` emits a `HIGH` `NON_LOOPBACK_INGRESS`
// finding. `MaxBodyBytes` falls back to 4 MiB in `internal/ingress` when <= 0.
type ServerConfig struct {
	Listen           string   `yaml:"listen"`
	AdminSocket      string   `yaml:"admin_socket"`
	AllowedHosts     []string `yaml:"allowed_hosts,omitempty"`
	AllowedOrigins   []string `yaml:"allowed_origins,omitempty"`
	MaxBodyBytes     int64    `yaml:"max_body_bytes,omitempty"`
	RequireSessionID bool     `yaml:"require_session_id,omitempty"`
}

// DefaultListenAddr is the default TCP address for Outpost's Streamable HTTP
// MCP ingress when `server.listen` is omitted or initialized via [DefaultConfig].
const DefaultListenAddr = "127.0.0.1:30000"

// SecretsConfig specifies filesystem locations for the AES-256-GCM vault and
// its 256-bit hex-encoded master key.
//
// Used by internal/daemon (startup and reload), internal/cli (`secret`, `init`,
// `doctor`, `tofu`, `approvals`), and as the fallback directory for Ed25519
// audit keys (`audit.key`/`audit.pub` alongside `MasterKeyPath`) when
// [AuditSignConfig] paths are omitted.
type SecretsConfig struct {
	MasterKeyPath string `yaml:"master_key_path"`
	VaultPath     string `yaml:"vault_path"`
}

// AuthConfig holds the list of authenticated MCP client identities permitted
// to connect to Outpost's HTTP ingress.
//
// Used by internal/ingress (bearer token verification), internal/interceptor
// (client-to-policy-profile lookup), and internal/cli (`client` subcommands).
type AuthConfig struct {
	Clients []ClientConfig `yaml:"clients"`
}

// ClientConfig defines one authorized MCP client identity, its hashed bearer
// token, and its bound authorization profile.
//
// Used by internal/ingress (constant-time SHA-256 bearer matching against
// `TokenHash`, formatted as `"sha256:<hex>"`), internal/interceptor
// (`EvaluatePolicyWithTier` looking up `PolicyProfile`), and `outpost client`
// CLI commands (`TokenHash` carries `json:"-"` so JSON output omits hashes).
type ClientConfig struct {
	ID            string `yaml:"id" json:"id"`
	TokenHash     string `yaml:"token_hash" json:"-"`
	PolicyProfile string `yaml:"policy_profile" json:"policy_profile"`
}

// UpstreamConfig defines a downstream MCP server, its transport (`"stdio"` or
// `"streamable_http"`), IFC security lattice labels, sandbox constraints,
// process lifecycle, and optional mTLS/OAuth 2.1 credentials.
//
// Used by internal/supervisor (spawning/restarting transports and resolving
// `secret://` references in `Env`/`Headers`), internal/transport, internal/sandbox,
// internal/compiler & internal/discovery (tool risk compilation),
// internal/multiplexer (lattice taint tracking), internal/broker (OAuth), and
// internal/preflight.
//
// Reader notes:
//   - `Trust` (`"trusted"` | `"semi_trusted"` | `"untrusted"`) and
//     `Sensitivity` (`"public"` | `"internal"` | `"confidential"` | `"secret"`)
//     drive IFC session taint and Lethal Trifecta gating.
//   - `AllowLoopback` bypasses `SafeDialer` SSRF loopback restrictions for
//     HTTP upstreams and OAuth `token_url` endpoints; keep false outside local
//     dev or tests.
//   - `Env` and `Headers` should reference vault entries via `secret://<name>`
//     rather than plaintext credentials.
type UpstreamConfig struct {
	Transport     string            `yaml:"transport"` // "stdio" | "streamable_http"
	Command       string            `yaml:"command,omitempty"`
	Args          []string          `yaml:"args,omitempty"`
	URL           string            `yaml:"url,omitempty"`
	Headers       map[string]string `yaml:"headers,omitempty"`
	Env           map[string]string `yaml:"env,omitempty"`
	Sandbox       SandboxConfig     `yaml:"sandbox,omitempty"`
	Lifecycle     LifecycleConfig   `yaml:"lifecycle,omitempty"`
	Trust         string            `yaml:"trust,omitempty"`          // "trusted" | "semi_trusted" | "untrusted"
	Sensitivity   string            `yaml:"sensitivity,omitempty"`    // "public" | "internal" | "confidential" | "secret"
	AllowLoopback bool              `yaml:"allow_loopback,omitempty"` // allows loopback URLs in SafeDialer (local dev/tests)
	TLS           TLSConfig         `yaml:"tls,omitempty"`
	OAuth         *OAuthConfig      `yaml:"oauth,omitempty"`
}

// TLSConfig configures optional custom CA verification and mTLS client
// certificates for `streamable_http` upstreams.
//
// Used by internal/transport (`BuildTLSConfig` in `dialer.go`), which expands
// `CAFile`, `ClientCert`, and `ClientKey` via [ExpandPath].
type TLSConfig struct {
	ClientCert string `yaml:"client_cert,omitempty"`
	ClientKey  string `yaml:"client_key,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty"`
}

// OAuthConfig configures Outpost's OAuth 2.1 token broker for a
// `streamable_http` upstream, supporting `client_credentials` and RFC 8693
// `token_exchange` grants with RFC 8707 `resource` binding.
//
// Used by internal/broker (`Manager`) to mint, cache, and inject bearer tokens
// into outbound upstream requests.
//
// Reader notes: `ClientSecret` and `SubjectToken` support `secret://<name>`
// vault references; `TokenURL` must use `https://` unless the parent
// [UpstreamConfig.AllowLoopback] is true for local HTTP testing.
type OAuthConfig struct {
	TokenURL     string   `yaml:"token_url"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret,omitempty"` // supports secret://
	Resource     string   `yaml:"resource,omitempty"`      // RFC 8707 audience indicator
	Scopes       []string `yaml:"scopes,omitempty"`
	GrantType    string   `yaml:"grant_type,omitempty"`    // "client_credentials" | "token_exchange"
	SubjectToken string   `yaml:"subject_token,omitempty"` // supports secret://
}

// SandboxConfig defines Linux Bubblewrap (`bwrap`), seccomp-BPF, Landlock VFS,
// egress proxy, and resource-limit isolation for `stdio` upstreams.
//
// Used by internal/sandbox (`Manager.PrepareCommand`), internal/compiler
// (determining network-exfiltration posture), internal/inspector (checking
// `ROBinds`/`RWBinds` path containment), and internal/preflight.
//
// Reader notes:
//   - `Seccomp` and `Landlock` are `*bool` defaulting to `true` via [BoolVal]
//     when omitted (`Landlock` activates when the kernel supports Landlock ABI).
//   - `internal/preflight` raises `CRITICAL` findings for `stdio` upstreams
//     with `Enabled: false` (`UNSANDBOXED_STDIO`), interpreter commands with
//     unrestricted network (`TOXIC_EXEC_NETWORK_COMBO`), or broad/sensitive
//     `RWBinds` (`BROAD_RW_BIND`).
type SandboxConfig struct {
	Enabled        bool     `yaml:"enabled"`
	ROBinds        []string `yaml:"ro_binds,omitempty"`
	RWBinds        []string `yaml:"rw_binds,omitempty"`
	Network        bool     `yaml:"network"`
	AllowedDomains []string `yaml:"allowed_domains,omitempty"`
	MemoryMaxMB    int      `yaml:"memory_max_mb,omitempty"`
	MaxOpenFiles   int      `yaml:"max_open_files,omitempty"`
	Seccomp        *bool    `yaml:"seccomp,omitempty"`
	Landlock       *bool    `yaml:"landlock,omitempty"`
}

// LifecycleConfig controls when an upstream transport is started, reaped on
// idle, and circuit-broken across repeated crashes.
//
// Used by internal/supervisor (`StartEager`, idle reaper loop, and restart
// backoff/circuit breaker). `Mode` accepts `"eager"` or `"on_demand"`;
// `IdleTimeout` and `RestartWindow` use Go `time.ParseDuration` strings.
type LifecycleConfig struct {
	Mode          string `yaml:"mode,omitempty"` // "eager" | "on_demand"
	IdleTimeout   string `yaml:"idle_timeout,omitempty"`
	MaxRestarts   int    `yaml:"max_restarts,omitempty"`
	RestartWindow string `yaml:"restart_window,omitempty"`
}

// PolicyProfile defines a named authorization profile referenced by
// [ClientConfig.PolicyProfile], evaluated first-match-wins across `Rules`
// before falling back to `Default` (`"allow"` | `"deny"` | `"ask"`).
//
// Used by internal/interceptor (`EvaluatePolicyWithTier`), internal/cli
// (`policy check`), and internal/preflight (flags `"allow"` defaults as
// `HIGH` `DEFAULT_ALLOW_POLICY`).
type PolicyProfile struct {
	Default string       `yaml:"default"` // "allow" | "deny" | "ask"
	Rules   []PolicyRule `yaml:"rules"`
}

// PolicyRule matches an upstream and tool glob list to an authorization
// action (`"allow"`, `"deny"`, or `"ask"`) with an optional blast-radius cap.
//
// Used by internal/interceptor (`EvaluatePolicyWithTier`).
//
// Reader note: when `MaxTier` is set, an unrecognized tier string fails closed
// (denies the call), and any tool whose compiled `BlastRadius` exceeds
// `MaxTier` is denied even if `Action` is `"allow"` or `"ask"`.
type PolicyRule struct {
	Upstream string   `yaml:"upstream"`
	Tools    []string `yaml:"tools"`
	Action   string   `yaml:"action"`             // "allow" | "deny" | "ask"
	MaxTier  string   `yaml:"max_tier,omitempty"` // optional compiled tier cap
}

// ObservabilityConfig configures structured JSONL audit logging and optional
// OpenTelemetry trace export.
//
// Used by internal/daemon (`audit.NewSignedLogger`) and internal/cli
// (`audit verify`, `tofu`). When [TOFUConfig.StorePath] is empty, `daemon` and
// `cli/tofu` also fall back to placing `tofu.json` in `filepath.Dir(AuditLog)`.
type ObservabilityConfig struct {
	AuditLog     string `yaml:"audit_log"`
	OtelEndpoint string `yaml:"otel_endpoint,omitempty"`
}

// SecurityConfig groups Outpost v2 defense-in-depth security controls.
//
// Used by internal/daemon (boot gating and subsystem wiring) and individual
// security packages (`tofu`, `dlp`, `taint`, `detector`, `hitl`, `ratelimit`,
// `audit`). When `StrictAuditBoot` is `true`, `daemon.New` aborts startup if
// `preflight.CheckConfig` reports any `CRITICAL` finding.
type SecurityConfig struct {
	StrictAuditBoot bool            `yaml:"strict_audit_boot,omitempty"`
	TOFU            TOFUConfig      `yaml:"tofu,omitempty"`
	DLP             DLPConfig       `yaml:"dlp,omitempty"`
	Taint           TaintConfig     `yaml:"taint,omitempty"`
	Detector        DetectorConfig  `yaml:"detector,omitempty"`
	HITL            HITLConfig      `yaml:"hitl,omitempty"`
	RateLimit       RateLimitConfig `yaml:"rate_limit,omitempty"`
	AuditSign       AuditSignConfig `yaml:"audit_sign,omitempty"`
}

// TOFUConfig configures Trust-On-First-Use HMAC pinning of discovered tool
// schemas and descriptions to detect rug-pull/shadowing mutations.
//
// Used by internal/daemon (opens `tofu.Store` with an HKDF subkey derived from
// the vault master key), internal/discovery, internal/tofu, and `outpost tofu`.
//
// Defaults: `Enabled` defaults to `true` via [BoolVal]; when `StorePath` is
// empty, callers default to `<dir(Observability.AuditLog)>/tofu.json`.
type TOFUConfig struct {
	Enabled             *bool  `yaml:"enabled,omitempty"`
	StorePath           string `yaml:"store_path,omitempty"`
	PinNewAsQuarantined bool   `yaml:"pin_new_as_quarantined,omitempty"`
}

// DLPConfig configures outbound response size caps and Data Loss Prevention
// redaction of vault secrets, credential regexes, and high-entropy tokens.
//
// Used by internal/dlp (`Redactor`).
//
// Defaults when omitted or <= 0: `Enabled` defaults to `true`,
// `MaxResponseBytes` to 512 KiB (524,288 bytes), and `EntropyThreshold` to 4.5
// bits/char.
type DLPConfig struct {
	Enabled          *bool   `yaml:"enabled,omitempty"`
	MaxResponseBytes int64   `yaml:"max_response_bytes,omitempty"`
	EntropyThreshold float64 `yaml:"entropy_threshold,omitempty"`
}

// TaintConfig configures IFC taint tracking, semantic MaxSim thresholds against
// confidential session data, and post-untrusted outbound sink call budgets.
//
// Used by internal/taint (`Store.OnRequest`, `evaluateSemanticMaxSim`) and
// internal/session (`Manager.OnRequest`).
//
// Defaults when omitted or <= 0: `Enabled` defaults to `true`,
// `SemanticSuspendThreshold` to `0.80`, `SemanticBlockThreshold` to `0.88`,
// and `PostUntrustedSinkCallBudget` to `5`.
type TaintConfig struct {
	Enabled                     *bool   `yaml:"enabled,omitempty"`
	SemanticSuspendThreshold    float64 `yaml:"semantic_suspend_threshold,omitempty"`
	SemanticBlockThreshold      float64 `yaml:"semantic_block_threshold,omitempty"`
	PostUntrustedSinkCallBudget int     `yaml:"post_untrusted_sink_call_budget,omitempty"`
}

// DetectorConfig configures the local ML prompt-injection classifier and
// clause embedding sidecar/model paths.
//
// Used by internal/detector (`NewService`), which expands `BinaryPath`,
// `ModelDir`, and `EmbedModelDir` via [ExpandPath]. `FailMode` controls
// behavior when the detector sidecar is unavailable (`"escalate"`, `"closed"`,
// or `"open"`).
type DetectorConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty"`
	BinaryPath    string `yaml:"binary_path,omitempty"`
	Model         string `yaml:"model,omitempty"`
	Variant       string `yaml:"variant,omitempty"`
	ModelDir      string `yaml:"model_dir,omitempty"`
	EmbedModelDir string `yaml:"embed_model_dir,omitempty"`
	FailMode      string `yaml:"fail_mode,omitempty"` // "escalate" | "closed" | "open"
}

// HITLConfig configures Human-In-The-Loop approval suspension, desktop alerts,
// and second-factor TOTP enforcement for destructive (`TIER_3_DESTRUCTIVE`)
// operations.
//
// Used by internal/hitl (`Gate.WaitApproval`). `Timeout` defaults to `"120s"`
// when empty or unparseable; `NotifyDesktop` invokes `notify-send` when found
// on `PATH`.
type HITLConfig struct {
	Timeout                   string `yaml:"timeout,omitempty"`
	NotifyDesktop             bool   `yaml:"notify_desktop,omitempty"`
	RequireTOTPForDestructive bool   `yaml:"require_totp_for_destructive,omitempty"`
}

// RateLimitConfig configures per-client token-bucket throttling, repeated
// identical-call loop breaking, and write idempotency response caching.
//
// Used by internal/ratelimit (`Limiter.OnRequest`, `Limiter.OnResponse`).
//
// Defaults when omitted or <= 0: `Enabled` defaults to `true`,
// `RequestsPerSec` to `20`, `Burst` to `40`, `LoopThreshold` to `3`,
// `LoopWindow` to `"10s"`, and `IdempotencyTTL` to `"60s"`.
type RateLimitConfig struct {
	Enabled        *bool   `yaml:"enabled,omitempty"`
	RequestsPerSec float64 `yaml:"requests_per_sec,omitempty"`
	Burst          int     `yaml:"burst,omitempty"`
	LoopThreshold  int     `yaml:"loop_threshold,omitempty"`
	LoopWindow     string  `yaml:"loop_window,omitempty"`
	IdempotencyTTL string  `yaml:"idempotency_ttl,omitempty"`
}

// AuditSignConfig configures Ed25519 hash-chain signing and verification of
// the JSONL audit log.
//
// Used by internal/daemon (`audit.LoadOrCreateSigner`), internal/cli (`init`,
// `doctor`, `audit verify`).
//
// Defaults: `Enabled` defaults to `true` via [BoolVal]; when `PrivateKeyPath`
// or `PublicKeyPath` is empty, `daemon` and `cli/audit` fall back to
// `audit.key`/`audit.pub` inside `filepath.Dir(Secrets.MasterKeyPath)`.
type AuditSignConfig struct {
	Enabled        *bool  `yaml:"enabled,omitempty"`
	PrivateKeyPath string `yaml:"private_key_path,omitempty"`
	PublicKeyPath  string `yaml:"public_key_path,omitempty"`
}

// BoolVal dereferences an optional `*bool` configuration toggle, returning def
// when b is nil so omitted YAML keys inherit safe defaults.
//
// Used across internal/daemon, internal/sandbox, internal/taint,
// internal/ratelimit, and internal/dlp.
func BoolVal(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

// ExpandPath expands a leading `~` or `~/` to the current user's home
// directory and expands `$VAR`/`${VAR}` environment references via
// `os.ExpandEnv`. Empty strings are returned unchanged.
//
// Used throughout Outpost (`config.Load`, `config.Save`, `daemon`, `cli`,
// `transport`, `sandbox`, `detector`, `inspector`, `preflight`) because
// [Load] preserves raw YAML paths verbatim.
func ExpandPath(p string) string {
	if p == "" {
		return p
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, os.ExpandEnv(p[2:]))
		}
	}
	return os.ExpandEnv(p)
}

// Load reads the YAML file at path (after [ExpandPath]), decodes it into a
// [Config], normalizes nil `Upstreams` and `Policies` maps to non-nil empty
// maps, and validates schema/cross-reference invariants via [Config.Validate].
//
// Used by internal/daemon (at boot and `Reload`) and internal/cli commands
// (`client`, `policy`, `secret`, `tofu`, `doctor`, `audit`, `preflight`).
//
// Unknown YAML fields are caught during decoding (`(*yaml.Decoder).Decode`
// with `KnownFields(true)`).
// Path values inside the returned struct remain unexpanded.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(ExpandPath(path))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config

	// fail on unknown fields
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("parse config yaml: %w", err)
		}
	}

	if cfg.Upstreams == nil {
		cfg.Upstreams = make(map[string]UpstreamConfig)
	}
	if cfg.Policies == nil {
		cfg.Policies = make(map[string]PolicyProfile)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks structural, enum, duration, and cross-reference invariants
// across c without making security-severity judgments (which belong in
// internal/preflight).
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}

	for _, name := range slices.Sorted(maps.Keys(c.Upstreams)) {
		if strings.TrimSpace(name) == "" || strings.Contains(name, "__") {
			return fmt.Errorf("invalid upstream name %q: must be non-empty and must not contain \"__\"", name)
		}
		if err := validateUpstream(name, c.Upstreams[name]); err != nil {
			return err
		}
	}

	seenClients := make(map[string]struct{}, len(c.Auth.Clients))
	for i, cl := range c.Auth.Clients {
		if strings.TrimSpace(cl.ID) == "" {
			return fmt.Errorf("auth.clients[%d].id must not be empty", i)
		}
		if _, dup := seenClients[cl.ID]; dup {
			return fmt.Errorf("duplicate client id %q", cl.ID)
		}
		seenClients[cl.ID] = struct{}{}
		if !strings.HasPrefix(cl.TokenHash, "sha256:") {
			return fmt.Errorf("client %q token_hash must have \"sha256:\" prefix", cl.ID)
		}
		rawHex := strings.TrimPrefix(cl.TokenHash, "sha256:")
		if len(rawHex) != 64 {
			return fmt.Errorf("client %q token_hash must be sha256:<64-hex-chars>", cl.ID)
		}
		if _, err := hex.DecodeString(rawHex); err != nil {
			return fmt.Errorf("client %q token_hash has invalid hex digest: %w", cl.ID, err)
		}
		if _, ok := c.Policies[cl.PolicyProfile]; !ok {
			return fmt.Errorf("client %q references unknown policy_profile %q", cl.ID, cl.PolicyProfile)
		}
	}

	if c.Server.MaxBodyBytes < 0 {
		return fmt.Errorf("server.max_body_bytes must be >= 0")
	}

	for _, name := range slices.Sorted(maps.Keys(c.Policies)) {
		prof := c.Policies[name]
		if err := validateEnum("policies."+name+".default", prof.Default, false, "allow", "deny", "ask"); err != nil {
			return err
		}
		for i, rule := range prof.Rules {
			if err := validateEnum(fmt.Sprintf("policies.%s.rules[%d].action", name, i), rule.Action, false, "allow", "deny", "ask"); err != nil {
				return err
			}
			if strings.TrimSpace(rule.MaxTier) != "" {
				if err := validateEnum(fmt.Sprintf("policies.%s.rules[%d].max_tier", name, i), strings.ToUpper(strings.TrimSpace(rule.MaxTier)), false, "TIER_0_READ", "TIER_1_WRITE", "TIER_2_EXEC", "TIER_3_DESTRUCTIVE"); err != nil {
					return err
				}
			}
		}
	}

	if c.Security.DLP.MaxResponseBytes < 0 {
		return fmt.Errorf("security.dlp.max_response_bytes must be >= 0")
	}
	if c.Security.DLP.EntropyThreshold < 0 {
		return fmt.Errorf("security.dlp.entropy_threshold must be >= 0")
	}
	if c.Security.RateLimit.RequestsPerSec < 0 {
		return fmt.Errorf("security.rate_limit.requests_per_sec must be >= 0")
	}
	if c.Security.RateLimit.Burst < 0 {
		return fmt.Errorf("security.rate_limit.burst must be >= 0")
	}
	if c.Security.RateLimit.LoopThreshold < 0 {
		return fmt.Errorf("security.rate_limit.loop_threshold must be >= 0")
	}
	if c.Security.Taint.PostUntrustedSinkCallBudget < 0 {
		return fmt.Errorf("security.taint.post_untrusted_sink_call_budget must be >= 0")
	}
	if c.Security.Taint.SemanticSuspendThreshold < 0 || c.Security.Taint.SemanticSuspendThreshold > 1 {
		return fmt.Errorf("security.taint.semantic_suspend_threshold must be between 0 and 1")
	}
	if c.Security.Taint.SemanticBlockThreshold < 0 || c.Security.Taint.SemanticBlockThreshold > 1 {
		return fmt.Errorf("security.taint.semantic_block_threshold must be between 0 and 1")
	}
	if c.Security.Taint.SemanticSuspendThreshold > 0 && c.Security.Taint.SemanticBlockThreshold > 0 &&
		c.Security.Taint.SemanticSuspendThreshold > c.Security.Taint.SemanticBlockThreshold {
		return fmt.Errorf("security.taint.semantic_suspend_threshold must be <= semantic_block_threshold")
	}

	if err := validateEnum("security.detector.fail_mode", c.Security.Detector.FailMode, true, "escalate", "closed", "open"); err != nil {
		return err
	}
	for _, d := range []struct {
		field string
		raw   string
	}{
		{"security.hitl.timeout", c.Security.HITL.Timeout},
		{"security.rate_limit.loop_window", c.Security.RateLimit.LoopWindow},
		{"security.rate_limit.idempotency_ttl", c.Security.RateLimit.IdempotencyTTL},
	} {
		if err := validatePositiveDuration(d.field, d.raw); err != nil {
			return err
		}
	}
	return nil
}

func validateUpstream(name string, u UpstreamConfig) error {
	prefix := "upstreams." + name
	for _, e := range []struct {
		field      string
		val        string
		allowEmpty bool
		allowed    []string
	}{
		{prefix + ".transport", u.Transport, false, []string{"stdio", "streamable_http"}},
		{prefix + ".trust", u.Trust, true, []string{"trusted", "semi_trusted", "untrusted"}},
		{prefix + ".sensitivity", u.Sensitivity, true, []string{"public", "internal", "confidential", "secret"}},
		{prefix + ".lifecycle.mode", u.Lifecycle.Mode, true, []string{"eager", "on_demand"}},
	} {
		if err := validateEnum(e.field, e.val, e.allowEmpty, e.allowed...); err != nil {
			return err
		}
	}
	if u.Transport == "stdio" && strings.TrimSpace(u.Command) == "" {
		return fmt.Errorf("%s.command must not be empty for stdio transport", prefix)
	}
	if u.Transport == "streamable_http" && strings.TrimSpace(u.URL) == "" {
		return fmt.Errorf("%s.url must not be empty for streamable_http transport", prefix)
	}
	if u.Lifecycle.MaxRestarts < 0 {
		return fmt.Errorf("%s.lifecycle.max_restarts must be >= 0", prefix)
	}
	if u.Sandbox.MemoryMaxMB < 0 {
		return fmt.Errorf("%s.sandbox.memory_max_mb must be >= 0", prefix)
	}
	if u.Sandbox.MaxOpenFiles < 0 {
		return fmt.Errorf("%s.sandbox.max_open_files must be >= 0", prefix)
	}
	if u.OAuth != nil {
		if err := validateEnum(prefix+".oauth.grant_type", u.OAuth.GrantType, true, "client_credentials", "token_exchange"); err != nil {
			return err
		}
	}
	if err := validatePositiveDuration(prefix+".lifecycle.idle_timeout", u.Lifecycle.IdleTimeout); err != nil {
		return err
	}
	return validatePositiveDuration(prefix+".lifecycle.restart_window", u.Lifecycle.RestartWindow)
}

func validateEnum(field, val string, allowEmpty bool, allowed ...string) error {
	if val == "" && allowEmpty {
		return nil
	}
	if slices.Contains(allowed, val) {
		return nil
	}
	return fmt.Errorf("invalid %s %q (allowed: %s)", field, val, strings.Join(allowed, ", "))
}

func validatePositiveDuration(field, raw string) error {
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, raw, err)
	}
	if d <= 0 {
		return fmt.Errorf("invalid %s %q: must be positive", field, raw)
	}
	return nil
}

// DefaultSocketPath returns the default Unix domain socket path for Outpost's
// control plane (`$XDG_RUNTIME_DIR/outpost/admin.sock`, falling back to
// `os.TempDir()/outpost-<uid>/admin.sock`).
func DefaultSocketPath() string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(runtimeDir) {
		return filepath.Join(runtimeDir, "outpost", "admin.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d", os.Getuid()), "admin.sock")
}

// Save marshals cfg to YAML and writes it atomically to path (after
// [ExpandPath]) via a `0600` temporary file (`os.CreateTemp`) and `os.Rename`,
// creating parent directories with `0700` permissions if needed.
//
// Used by internal/cli (`outpost init`, `outpost client add`, `outpost client
// rm`) and test fixtures. Callers performing concurrent read-modify-write
// edits against the same `outpost.yaml` should serialize them via [WithLock].
func Save(path string, cfg *Config) error {
	target := ExpandPath(path)
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config yaml: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".outpost-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("rename temp config: %w", err)
	}
	cleanup = false
	return nil
}

// WithLock acquires an exclusive advisory flock on `<path>.lock` (after
// [ExpandPath]) while running fn, serializing read-modify-write config edits.
func WithLock(path string, fn func() error) error {
	target := ExpandPath(path)
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config lock dir: %w", err)
	}
	lockFile, err := os.OpenFile(target+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open config lock: %w", err)
	}
	defer lockFile.Close()
	for {
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("lock config: %w", err)
		}
		break
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

// DefaultConfig constructs a hardened starter [Config] using configDir (for
// `master.key`, `secrets.enc`, and `audit.key`/`audit.pub`), dataDir (for
// `audit.jsonl` and `tofu.json`), and socketPath (for `server.admin_socket`).
//
// Used by `outpost init` (internal/cli) and integration/security tests.
// Ships one sandboxed `on_demand` `example-fs` upstream (with seccomp and
// Landlock enabled), a deny-by-default `dev-standard` policy profile, and
// default-enabled TOFU, DLP, Taint, HITL, RateLimit, and AuditSign settings.
func DefaultConfig(configDir, dataDir, socketPath string) *Config {
	return &Config{
		Server: ServerConfig{
			Listen:       DefaultListenAddr,
			AdminSocket:  socketPath,
			MaxBodyBytes: 4 * 1024 * 1024,
		},
		Secrets: SecretsConfig{
			MasterKeyPath: filepath.Join(configDir, "master.key"),
			VaultPath:     filepath.Join(configDir, "secrets.enc"),
		},
		Auth: AuthConfig{
			Clients: []ClientConfig{},
		},
		Upstreams: map[string]UpstreamConfig{
			"example-fs": {
				Transport:   "stdio",
				Command:     "npx",
				Args:        []string{"-y", "@modelcontextprotocol/server-filesystem", "/tmp/outpost-workspace"},
				Trust:       "trusted",
				Sensitivity: "internal",
				Sandbox: SandboxConfig{
					Enabled: true,
					ROBinds: []string{
						"/usr", "/lib", "/lib64", "/bin",
						"/etc/ssl", "/etc/pki", "/etc/resolv.conf", "/run/systemd/resolve",
						"/etc/crypto-policies",
						"/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf",
					},
					RWBinds:        []string{"/tmp/outpost-workspace"},
					Network:        true,
					AllowedDomains: []string{"registry.npmjs.org"},
					Seccomp:        new(true),
					Landlock:       new(true),
				},
				Lifecycle: LifecycleConfig{
					Mode:          "on_demand",
					IdleTimeout:   "10m",
					MaxRestarts:   5,
					RestartWindow: "1m",
				},
			},
		},
		Policies: map[string]PolicyProfile{
			"dev-standard": {
				Default: "deny",
				Rules: []PolicyRule{
					{
						Upstream: "example-fs",
						Tools:    []string{"read_*", "list_*"},
						Action:   "allow",
					},
				},
			},
		},
		Observability: ObservabilityConfig{
			AuditLog: filepath.Join(dataDir, "audit.jsonl"),
		},
		Security: SecurityConfig{
			TOFU: TOFUConfig{
				Enabled:   new(true),
				StorePath: filepath.Join(dataDir, "tofu.json"),
			},
			DLP: DLPConfig{
				Enabled:          new(true),
				MaxResponseBytes: 512 * 1024,
				EntropyThreshold: 4.5,
			},
			Taint: TaintConfig{
				Enabled:                     new(true),
				SemanticSuspendThreshold:    0.80,
				SemanticBlockThreshold:      0.88,
				PostUntrustedSinkCallBudget: 5,
			},
			HITL: HITLConfig{
				Timeout:                   "120s",
				RequireTOTPForDestructive: false,
			},
			RateLimit: RateLimitConfig{
				Enabled:        new(true),
				RequestsPerSec: 20,
				Burst:          40,
				LoopThreshold:  3,
				LoopWindow:     "10s",
				IdempotencyTTL: "60s",
			},
			AuditSign: AuditSignConfig{
				Enabled:        new(true),
				PrivateKeyPath: filepath.Join(configDir, "audit.key"),
				PublicKeyPath:  filepath.Join(configDir, "audit.pub"),
			},
		},
	}
}
