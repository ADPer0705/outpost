package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config -- top level config struct
type Config struct {
	Server        ServerConfig              `yaml:"server"`
	Secrets       SecretsConfig             `yaml:"secrets"`
	Auth          AuthConfig                `yaml:"auth"`
	Upstreams     map[string]UpstreamConfig `yaml:"upstreams"`
	Policies      map[string]PolicyProfile  `yaml:"policies"`
	Observability ObservabilityConfig       `yaml:"observability"`
	Security      SecurityConfig            `yaml:"security,omitempty"`
}

type ServerConfig struct {
	Listen           string   `yaml:"listen"`
	AdminSocket      string   `yaml:"admin_socket"`
	AllowedHosts     []string `yaml:"allowed_hosts,omitempty"`
	AllowedOrigins   []string `yaml:"allowed_origins,omitempty"`
	MaxBodyBytes     int64    `yaml:"max_body_bytes,omitempty"`
	RequireSessionID bool     `yaml:"require_session_id,omitempty"`
}

type SecretsConfig struct {
	MasterKeyPath string `yaml:"master_key_path"`
	VaultPath     string `yaml:"vault_path"`
}

type AuthConfig struct {
	Clients []ClientConfig `yaml:"clients"`
}

type ClientConfig struct {
	ID            string `yaml:"id"`
	TokenHash     string `yaml:"token_hash"`
	PolicyProfile string `yaml:"policy_profile"`
}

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

type TLSConfig struct {
	ClientCert string `yaml:"client_cert,omitempty"`
	ClientKey  string `yaml:"client_key,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty"`
}

type OAuthConfig struct {
	TokenURL     string   `yaml:"token_url"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret,omitempty"` // supports secret://
	Resource     string   `yaml:"resource,omitempty"`      // RFC 8707 audience indicator
	Scopes       []string `yaml:"scopes,omitempty"`
	GrantType    string   `yaml:"grant_type,omitempty"`    // "client_credentials" | "token_exchange"
	SubjectToken string   `yaml:"subject_token,omitempty"` // supports secret://
}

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

type LifecycleConfig struct {
	Mode          string `yaml:"mode,omitempty"` // "eager" | "on_demand"
	IdleTimeout   string `yaml:"idle_timeout,omitempty"`
	MaxRestarts   int    `yaml:"max_restarts,omitempty"`
	RestartWindow string `yaml:"restart_window,omitempty"`
}

type PolicyProfile struct {
	Default string       `yaml:"default"` // "allow" | "deny"
	Rules   []PolicyRule `yaml:"rules"`
}

type PolicyRule struct {
	Upstream string   `yaml:"upstream"`
	Tools    []string `yaml:"tools"`
	Action   string   `yaml:"action"`             // "allow" | "deny" | "ask"
	MaxTier  string   `yaml:"max_tier,omitempty"` // optional compiled tier cap
}

type ObservabilityConfig struct {
	AuditLog     string `yaml:"audit_log"`
	OtelEndpoint string `yaml:"otel_endpoint,omitempty"`
}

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

type TOFUConfig struct {
	Enabled             *bool  `yaml:"enabled,omitempty"`
	StorePath           string `yaml:"store_path,omitempty"`
	PinNewAsQuarantined bool   `yaml:"pin_new_as_quarantined,omitempty"`
}

type DLPConfig struct {
	Enabled          *bool   `yaml:"enabled,omitempty"`
	MaxResponseBytes int64   `yaml:"max_response_bytes,omitempty"`
	EntropyThreshold float64 `yaml:"entropy_threshold,omitempty"`
}

type TaintConfig struct {
	Enabled                     *bool   `yaml:"enabled,omitempty"`
	SemanticSuspendThreshold    float64 `yaml:"semantic_suspend_threshold,omitempty"`
	SemanticBlockThreshold      float64 `yaml:"semantic_block_threshold,omitempty"`
	PostUntrustedSinkCallBudget int     `yaml:"post_untrusted_sink_call_budget,omitempty"`
}

type DetectorConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty"`
	BinaryPath    string `yaml:"binary_path,omitempty"`
	Model         string `yaml:"model,omitempty"`
	Variant       string `yaml:"variant,omitempty"`
	ModelDir      string `yaml:"model_dir,omitempty"`
	EmbedModelDir string `yaml:"embed_model_dir,omitempty"`
	FailMode      string `yaml:"fail_mode,omitempty"` // "escalate" | "closed" | "open"
}

type HITLConfig struct {
	Timeout                   string `yaml:"timeout,omitempty"`
	NotifyDesktop             bool   `yaml:"notify_desktop,omitempty"`
	RequireTOTPForDestructive bool   `yaml:"require_totp_for_destructive,omitempty"`
}

type RateLimitConfig struct {
	Enabled        *bool   `yaml:"enabled,omitempty"`
	RequestsPerSec float64 `yaml:"requests_per_sec,omitempty"`
	Burst          int     `yaml:"burst,omitempty"`
	LoopThreshold  int     `yaml:"loop_threshold,omitempty"`
	LoopWindow     string  `yaml:"loop_window,omitempty"`
	IdempotencyTTL string  `yaml:"idempotency_ttl,omitempty"`
}

type AuditSignConfig struct {
	Enabled        *bool  `yaml:"enabled,omitempty"`
	PrivateKeyPath string `yaml:"private_key_path,omitempty"`
	PublicKeyPath  string `yaml:"public_key_path,omitempty"`
}

// BoolVal dereferences an optional *bool config toggle with a default fallback.
func BoolVal(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool {
	return &b
}

// Handle paths containing "~" from config
func ExpandPath(p string) string {
	if p == "" {
		return p
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return os.ExpandEnv(p)
}

// Loading config from persistent storage -- reading and parsing
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(ExpandPath(path))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}
	if cfg.Upstreams == nil {
		cfg.Upstreams = make(map[string]UpstreamConfig)
	}
	if cfg.Policies == nil {
		cfg.Policies = make(map[string]PolicyProfile)
	}
	return &cfg, nil
}

// Writing config to persistent storage
func Save(path string, cfg *Config) error {
	target := ExpandPath(path)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config yaml: %w", err)
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	return os.Rename(tmp, target)
}

// Making default config
func DefaultConfig(configDir, dataDir, socketPath string) *Config {
	return &Config{
		Server: ServerConfig{
			Listen:       "127.0.0.1:8080",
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
				Args:        []string{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"},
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
					RWBinds:  []string{},
					Network:  true,
					Seccomp:  BoolPtr(true),
					Landlock: BoolPtr(true),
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
				Enabled:   BoolPtr(true),
				StorePath: filepath.Join(dataDir, "tofu.json"),
			},
			DLP: DLPConfig{
				Enabled:          BoolPtr(true),
				MaxResponseBytes: 512 * 1024,
				EntropyThreshold: 4.5,
			},
			Taint: TaintConfig{
				Enabled:                     BoolPtr(true),
				SemanticSuspendThreshold:    0.80,
				SemanticBlockThreshold:      0.88,
				PostUntrustedSinkCallBudget: 5,
			},
			HITL: HITLConfig{
				Timeout:                   "120s",
				RequireTOTPForDestructive: false,
			},
			RateLimit: RateLimitConfig{
				Enabled:        BoolPtr(true),
				RequestsPerSec: 20,
				Burst:          40,
				LoopThreshold:  3,
				LoopWindow:     "10s",
				IdempotencyTTL: "60s",
			},
			AuditSign: AuditSignConfig{
				Enabled:        BoolPtr(true),
				PrivateKeyPath: filepath.Join(configDir, "audit.key"),
				PublicKeyPath:  filepath.Join(configDir, "audit.pub"),
			},
		},
	}
}
