package config

// =============================================================================
// Core schema
// =============================================================================

// Config is the root configuration structure mapped from outpost.yaml.
//
// Used by internal/daemon (at startup and live reload via a func() *Config
// provider), internal/preflight (pre-boot security checks), internal/cli
// commands (init, client, policy, secret, tofu, doctor, audit, preflight), and
// runtime pipeline stages (ingress, interceptor, ratelimit, inspector, taint,
// session, dlp, hitl, multiplexer).
//
// Note: [Load] guarantees Upstreams and Policies are non-nil maps, while path
// fields remain unexpanded until passed through [ExpandPath] by callers.
type Config struct {
	Server        ServerConfig              `yaml:"server" json:"server"`
	Secrets       SecretsConfig             `yaml:"secrets" json:"secrets"`
	Auth          AuthConfig                `yaml:"auth" json:"auth"`
	Upstreams     map[string]UpstreamConfig `yaml:"upstreams" json:"upstreams"`
	Policies      map[string]PolicyProfile  `yaml:"policies" json:"policies"`
	Observability ObservabilityConfig       `yaml:"observability" json:"observability"`
	Security      SecurityConfig            `yaml:"security,omitempty" json:"security,omitempty"`
}

// ServerConfig configures Outpost's Streamable HTTP MCP ingress listener and
// local Unix admin control socket.
//
// Used by internal/ingress (HTTPHandler host/origin validation, request size
// ceiling, and session enforcement), internal/daemon (binding the HTTP server
// and control socket), and internal/preflight.
//
// Security note: if Listen binds to a non-loopback address (anything other than
// 127.0.0.1, localhost, or ::1) without at least one entry in AllowedHosts,
// internal/preflight emits a HIGH NON_LOOPBACK_INGRESS finding. MaxBodyBytes
// falls back to 4 MiB in internal/ingress when <= 0.
type ServerConfig struct {
	Listen           string   `yaml:"listen" json:"listen"`
	UIListen         string   `yaml:"ui_listen,omitempty" json:"ui_listen,omitempty"`
	AdminSocket      string   `yaml:"admin_socket" json:"admin_socket"`
	AllowedHosts     []string `yaml:"allowed_hosts,omitempty" json:"allowed_hosts,omitempty"`
	AllowedOrigins   []string `yaml:"allowed_origins,omitempty" json:"allowed_origins,omitempty"`
	MaxBodyBytes     int64    `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	RequireSessionID bool     `yaml:"require_session_id,omitempty" json:"require_session_id,omitempty"`
}

// SecretsConfig specifies filesystem locations for the AES-256-GCM vault and
// its 256-bit hex-encoded master key.
//
// Used by internal/daemon (startup and reload), internal/cli (secret, init,
// doctor, tofu, approvals), and as the fallback directory for Ed25519 audit
// keys (audit.key/audit.pub alongside MasterKeyPath) when [AuditSignConfig]
// paths are omitted.
type SecretsConfig struct {
	MasterKeyPath string `yaml:"master_key_path" json:"master_key_path"`
	VaultPath     string `yaml:"vault_path" json:"vault_path"`
}

// AuthConfig holds the list of authenticated MCP client identities permitted
// to connect to Outpost's HTTP ingress.
//
// Used by internal/ingress (bearer token verification), internal/interceptor
// (client-to-policy-profile lookup), and internal/cli (client subcommands).
type AuthConfig struct {
	Clients []ClientConfig `yaml:"clients" json:"clients"`
}

// ClientConfig defines one authorized MCP client identity, its hashed bearer
// token, and its bound authorization profile.
//
// Used by internal/ingress (constant-time SHA-256 bearer matching against
// TokenHash, formatted as "sha256:<hex>"), internal/interceptor
// (EvaluatePolicyWithTier looking up PolicyProfile), and outpost client CLI
// commands (TokenHash carries json:"-" so JSON output omits hashes).
type ClientConfig struct {
	ID            string `yaml:"id" json:"id"`
	TokenHash     string `yaml:"token_hash" json:"-"`
	PolicyProfile string `yaml:"policy_profile" json:"policy_profile"`
}

// ObservabilityConfig configures structured JSONL audit logging.
//
// Used by internal/daemon (audit.NewSignedLogger) and internal/cli (audit
// verify, tofu). When [TOFUConfig.StorePath] is empty, daemon and cli/tofu
// also fall back to placing tofu.json in filepath.Dir(AuditLog).
type ObservabilityConfig struct {
	AuditLog string `yaml:"audit_log" json:"audit_log"`
}

// =============================================================================
// Upstream & sandbox schema
// =============================================================================

// UpstreamConfig defines a downstream MCP server, its transport ("stdio" or
// "streamable_http"), IFC security lattice labels, sandbox constraints, process
// lifecycle, and optional mTLS/OAuth 2.1 credentials.
//
// Used by internal/supervisor (spawning/restarting transports and resolving
// secret:// references in Env/Headers), internal/transport, internal/sandbox,
// internal/compiler & internal/discovery (tool risk compilation),
// internal/multiplexer (lattice taint tracking), internal/broker (OAuth), and
// internal/preflight.
//
// Reader notes:
//
//   - Trust ("trusted" | "semi_trusted" | "untrusted") and Sensitivity
//     ("public" | "internal" | "confidential" | "secret") drive IFC session
//     taint and Lethal Trifecta gating.
//   - AllowLoopback bypasses SafeDialer SSRF loopback restrictions for HTTP
//     upstreams and OAuth token_url endpoints; keep false outside local dev or
//     tests.
//   - Env and Headers should reference vault entries via secret://<name> rather
//     than plaintext credentials.
type UpstreamConfig struct {
	Transport string            `yaml:"transport" json:"transport"` // "stdio" | "streamable_http"
	Command   string            `yaml:"command,omitempty" json:"command,omitempty"`
	Args      []string          `yaml:"args,omitempty" json:"args,omitempty"`
	URL       string            `yaml:"url,omitempty" json:"url,omitempty"`
	Headers   map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Env       map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	Sandbox   SandboxConfig     `yaml:"sandbox,omitempty" json:"sandbox,omitempty"`
	Lifecycle LifecycleConfig   `yaml:"lifecycle,omitempty" json:"lifecycle,omitempty"`
	// Trust is "trusted", "semi_trusted", or "untrusted".
	Trust string `yaml:"trust,omitempty" json:"trust,omitempty"`
	// Sensitivity is "public", "internal", "confidential", or "secret".
	Sensitivity string `yaml:"sensitivity,omitempty" json:"sensitivity,omitempty"`
	// AllowLoopback allows loopback URLs in SafeDialer (local dev/tests).
	AllowLoopback bool         `yaml:"allow_loopback,omitempty" json:"allow_loopback,omitempty"`
	TLS           TLSConfig    `yaml:"tls,omitempty" json:"tls,omitempty"`
	OAuth         *OAuthConfig `yaml:"oauth,omitempty" json:"oauth,omitempty"`
}

// TLSConfig configures optional custom CA verification and mTLS client
// certificates for streamable_http upstreams.
//
// Used by internal/transport (BuildTLSConfig in dialer.go), which expands
// CAFile, ClientCert, and ClientKey via [ExpandPath].
type TLSConfig struct {
	ClientCert string `yaml:"client_cert,omitempty" json:"client_cert,omitempty"`
	ClientKey  string `yaml:"client_key,omitempty" json:"client_key,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`
}

// OAuthConfig configures Outpost's OAuth 2.1 token broker for a streamable_http
// upstream, supporting client_credentials and RFC 8693 token_exchange grants
// with RFC 8707 resource binding.
//
// Used by internal/broker (Manager) to mint, cache, and inject bearer tokens
// into outbound upstream requests.
//
// Reader notes: ClientSecret and SubjectToken support secret://<name> vault
// references; TokenURL must use https:// unless the parent
// [UpstreamConfig.AllowLoopback] is true for local HTTP testing.
type OAuthConfig struct {
	TokenURL     string `yaml:"token_url" json:"token_url"`
	ClientID     string `yaml:"client_id" json:"client_id"`
	ClientSecret string `yaml:"client_secret,omitempty" json:"client_secret,omitempty"` // supports secret://
	// Resource sets the RFC 8707 target audience indicator.
	Resource string   `yaml:"resource,omitempty" json:"resource,omitempty"`
	Scopes   []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	// GrantType selects "client_credentials" or "token_exchange".
	GrantType    string `yaml:"grant_type,omitempty" json:"grant_type,omitempty"`
	SubjectToken string `yaml:"subject_token,omitempty" json:"subject_token,omitempty"` // supports secret://
}

// SandboxConfig defines Linux Bubblewrap (bwrap), seccomp-BPF, Landlock VFS,
// egress proxy, and resource-limit isolation for stdio upstreams.
//
// Used by internal/sandbox (Manager.PrepareCommand), internal/compiler
// (determining network-exfiltration posture), internal/inspector (checking
// ROBinds/RWBinds path containment), and internal/preflight.
//
// Reader notes:
//
//   - Seccomp and Landlock are *bool defaulting to true via [BoolVal] when
//     omitted (Landlock activates when the kernel supports Landlock ABI).
//   - internal/preflight raises CRITICAL findings for stdio upstreams with
//     Enabled: false (UNSANDBOXED_STDIO), interpreter commands with
//     unrestricted network (TOXIC_EXEC_NETWORK_COMBO), or broad/sensitive
//     RWBinds (BROAD_RW_BIND).
type SandboxConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	ROBinds        []string `yaml:"ro_binds,omitempty" json:"ro_binds,omitempty"`
	RWBinds        []string `yaml:"rw_binds,omitempty" json:"rw_binds,omitempty"`
	Network        bool     `yaml:"network" json:"network"`
	AllowedDomains []string `yaml:"allowed_domains,omitempty" json:"allowed_domains,omitempty"`
	MemoryMaxMB    int      `yaml:"memory_max_mb,omitempty" json:"memory_max_mb,omitempty"`
	MaxOpenFiles   int      `yaml:"max_open_files,omitempty" json:"max_open_files,omitempty"`
	Seccomp        *bool    `yaml:"seccomp,omitempty" json:"seccomp,omitempty"`
	Landlock       *bool    `yaml:"landlock,omitempty" json:"landlock,omitempty"`
}

// LifecycleConfig controls when an upstream transport is started, reaped on
// idle, and circuit-broken across repeated crashes.
//
// Used by internal/supervisor (StartEager, idle reaper loop, and restart
// backoff/circuit breaker). Mode accepts "eager" or "on_demand"; IdleTimeout
// and RestartWindow use Go [time.ParseDuration] strings.
type LifecycleConfig struct {
	Mode          string `yaml:"mode,omitempty" json:"mode,omitempty"` // "eager" | "on_demand"
	IdleTimeout   string `yaml:"idle_timeout,omitempty" json:"idle_timeout,omitempty"`
	MaxRestarts   int    `yaml:"max_restarts,omitempty" json:"max_restarts,omitempty"`
	RestartWindow string `yaml:"restart_window,omitempty" json:"restart_window,omitempty"`
}

// =============================================================================
// Policy schema
// =============================================================================

// PolicyProfile defines a named authorization profile referenced by
// [ClientConfig.PolicyProfile], evaluated first-match-wins across Rules before
// falling back to Default ("allow" | "deny" | "ask").
//
// Used by internal/interceptor (EvaluatePolicyWithTier), internal/cli (policy
// check), and internal/preflight (flags "allow" defaults as HIGH
// DEFAULT_ALLOW_POLICY).
type PolicyProfile struct {
	Default string       `yaml:"default" json:"default"` // "allow" | "deny" | "ask"
	Rules   []PolicyRule `yaml:"rules" json:"rules"`
}

// PolicyRule matches an upstream and tool glob list to an authorization
// action ("allow", "deny", or "ask") with an optional blast-radius cap.
//
// Used by internal/interceptor (EvaluatePolicyWithTier).
//
// Reader note: when MaxTier is set, an unrecognized tier string fails closed
// (denies the call), and any tool whose compiled BlastRadius exceeds MaxTier
// is denied even if Action is "allow" or "ask".
type PolicyRule struct {
	Upstream string   `yaml:"upstream" json:"upstream"`
	Tools    []string `yaml:"tools" json:"tools"`
	Action   string   `yaml:"action" json:"action"`                         // "allow" | "deny" | "ask"
	MaxTier  string   `yaml:"max_tier,omitempty" json:"max_tier,omitempty"` // optional compiled tier cap
}

// =============================================================================
// Security schema
// =============================================================================

// SecurityConfig groups Outpost v2 defense-in-depth security controls.
//
// Used by internal/daemon (boot gating and subsystem wiring) and individual
// security packages (tofu, dlp, taint, detector, hitl, ratelimit, audit). When
// StrictAuditBoot is true, daemon.New aborts startup if preflight.CheckConfig
// reports any unaccepted CRITICAL finding; AcceptedRisks records explicit,
// scoped user waivers evaluated by preflight.
type SecurityConfig struct {
	StrictAuditBoot bool                 `yaml:"strict_audit_boot,omitempty" json:"strict_audit_boot,omitempty"`
	AcceptedRisks   []AcceptedRiskConfig `yaml:"accepted_risks,omitempty" json:"accepted_risks,omitempty"`
	TOFU            TOFUConfig           `yaml:"tofu,omitempty" json:"tofu,omitempty"`
	DLP             DLPConfig            `yaml:"dlp,omitempty" json:"dlp,omitempty"`
	Taint           TaintConfig          `yaml:"taint,omitempty" json:"taint,omitempty"`
	Detector        DetectorConfig       `yaml:"detector,omitempty" json:"detector,omitempty"`
	HITL            HITLConfig           `yaml:"hitl,omitempty" json:"hitl,omitempty"`
	RateLimit       RateLimitConfig      `yaml:"rate_limit,omitempty" json:"rate_limit,omitempty"`
	AuditSign       AuditSignConfig      `yaml:"audit_sign,omitempty" json:"audit_sign,omitempty"`
}

// AcceptedRiskConfig records an explicit, scoped user waiver for a single
// preflight finding identified by exact (Code, Target) pair and reason.
type AcceptedRiskConfig struct {
	Code   string `yaml:"code" json:"code"`
	Target string `yaml:"target" json:"target"`
	Reason string `yaml:"reason" json:"reason"`
}

// TOFUConfig configures Trust-On-First-Use HMAC pinning of discovered tool
// schemas and descriptions to detect rug-pull/shadowing mutations.
//
// Used by internal/daemon (opens tofu.Store with an HKDF subkey derived from
// the vault master key), internal/discovery, internal/tofu, and outpost tofu.
//
// Defaults: Enabled defaults to true via [BoolVal]; when StorePath is empty,
// callers default to <dir(Observability.AuditLog)>/tofu.json.
type TOFUConfig struct {
	Enabled             *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	StorePath           string `yaml:"store_path,omitempty" json:"store_path,omitempty"`
	PinNewAsQuarantined bool   `yaml:"pin_new_as_quarantined,omitempty" json:"pin_new_as_quarantined,omitempty"`
}

// DLPConfig configures outbound response size caps and Data Loss Prevention
// redaction of vault secrets, credential regexes, and high-entropy tokens.
//
// Used by internal/dlp (Redactor).
//
// Defaults when omitted or <= 0: Enabled defaults to true, MaxResponseBytes to
// 512 KiB (524,288 bytes), and EntropyThreshold to 4.5 bits/char.
type DLPConfig struct {
	Enabled          *bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	MaxResponseBytes int64   `yaml:"max_response_bytes,omitempty" json:"max_response_bytes,omitempty"`
	EntropyThreshold float64 `yaml:"entropy_threshold,omitempty" json:"entropy_threshold,omitempty"`
}

// TaintConfig configures IFC taint tracking, semantic MaxSim thresholds against
// confidential session data, and post-untrusted outbound sink call budgets.
//
// Used by internal/taint (Store.OnRequest, evaluateSemanticMaxSim) and
// internal/session (Manager.OnRequest).
//
// Defaults when omitted or <= 0: Enabled defaults to true,
// SemanticSuspendThreshold to 0.80, SemanticBlockThreshold to 0.88, and
// PostUntrustedSinkCallBudget to 5.
type TaintConfig struct {
	Enabled                     *bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	SemanticSuspendThreshold    float64 `yaml:"semantic_suspend_threshold,omitempty" json:"semantic_suspend_threshold,omitempty"`
	SemanticBlockThreshold      float64 `yaml:"semantic_block_threshold,omitempty" json:"semantic_block_threshold,omitempty"`
	PostUntrustedSinkCallBudget int     `yaml:"post_untrusted_sink_call_budget,omitempty" json:"post_untrusted_sink_call_budget,omitempty"`
}

// DetectorConfig configures the local pure-Go prompt-injection classifier and
// semantic clause embedding model.
//
// Used by internal/detector (NewService), which expands ModelDir via
// [ExpandPath]. FailMode controls behavior when the detector model is
// unavailable ("escalate", "closed", or "open").
type DetectorConfig struct {
	Enabled  bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	ModelDir string `yaml:"model_dir,omitempty" json:"model_dir,omitempty"`
	FailMode string `yaml:"fail_mode,omitempty" json:"fail_mode,omitempty"` // "escalate" | "closed" | "open"
}

// HITLConfig configures Human-In-The-Loop approval suspension, desktop alerts,
// and second-factor TOTP enforcement for destructive (TIER_3_DESTRUCTIVE)
// operations.
//
// Used by internal/hitl (Gate.WaitApproval). Timeout defaults to "120s" when
// empty or unparseable; NotifyDesktop invokes notify-send when found on PATH.
type HITLConfig struct {
	Timeout                   string `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	NotifyDesktop             bool   `yaml:"notify_desktop,omitempty" json:"notify_desktop,omitempty"`
	RequireTOTPForDestructive bool   `yaml:"require_totp_for_destructive,omitempty" json:"require_totp_for_destructive,omitempty"`
}

// RateLimitConfig configures per-client token-bucket throttling, repeated
// identical-call loop breaking, and write idempotency response caching.
//
// Used by internal/ratelimit (Limiter.OnRequest, Limiter.OnResponse).
//
// Defaults when omitted or <= 0: Enabled defaults to true, RequestsPerSec to
// 20, Burst to 40, LoopThreshold to 3, LoopWindow to "10s", and IdempotencyTTL
// to "60s".
type RateLimitConfig struct {
	Enabled        *bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	RequestsPerSec float64 `yaml:"requests_per_sec,omitempty" json:"requests_per_sec,omitempty"`
	Burst          int     `yaml:"burst,omitempty" json:"burst,omitempty"`
	LoopThreshold  int     `yaml:"loop_threshold,omitempty" json:"loop_threshold,omitempty"`
	LoopWindow     string  `yaml:"loop_window,omitempty" json:"loop_window,omitempty"`
	IdempotencyTTL string  `yaml:"idempotency_ttl,omitempty" json:"idempotency_ttl,omitempty"`
}

// AuditSignConfig configures Ed25519 hash-chain signing and verification of
// the JSONL audit log.
//
// Used by internal/daemon (audit.LoadOrCreateSigner) and internal/cli (init,
// doctor, audit verify).
//
// Defaults: Enabled defaults to true via [BoolVal]; when PrivateKeyPath or
// PublicKeyPath is empty, daemon and cli/audit fall back to audit.key/audit.pub
// inside filepath.Dir(Secrets.MasterKeyPath).
type AuditSignConfig struct {
	Enabled        *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	PrivateKeyPath string `yaml:"private_key_path,omitempty" json:"private_key_path,omitempty"`
	PublicKeyPath  string `yaml:"public_key_path,omitempty" json:"public_key_path,omitempty"`
}
