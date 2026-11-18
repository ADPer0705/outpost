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
}

type ServerConfig struct {
	Listen      string `yaml:"listen"`
	AdminSocket string `yaml:"admin_socket"`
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
	Transport string            `yaml:"transport"` // "stdio" | "streamable_http"
	Command   string            `yaml:"command,omitempty"`
	Args      []string          `yaml:"args,omitempty"`
	URL       string            `yaml:"url,omitempty"`
	Headers   map[string]string `yaml:"headers,omitempty"`
	Env       map[string]string `yaml:"env,omitempty"`
	Sandbox   SandboxConfig     `yaml:"sandbox,omitempty"`
	Lifecycle LifecycleConfig   `yaml:"lifecycle,omitempty"`
}

type SandboxConfig struct {
	Enabled bool     `yaml:"enabled"`
	ROBinds []string `yaml:"ro_binds,omitempty"`
	RWBinds []string `yaml:"rw_binds,omitempty"`
	Network bool     `yaml:"network"`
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
	Action   string   `yaml:"action"` // "allow" | "deny"
}

type ObservabilityConfig struct {
	AuditLog     string `yaml:"audit_log"`
	OtelEndpoint string `yaml:"otel_endpoint,omitempty"`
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
// What is .tmp??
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
			Listen:      "127.0.0.1:8080",
			AdminSocket: socketPath,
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
				Transport: "stdio",
				Command:   "npx",
				Args:      []string{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"},
				Sandbox: SandboxConfig{
					Enabled: true,
					ROBinds: []string{
						"/usr", "/lib", "/lib64", "/bin",
						"/etc/ssl", "/etc/pki", "/etc/resolv.conf", "/run/systemd/resolve",
						"/etc/crypto-policies",
						"/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf",
					},
					RWBinds: []string{},
					Network: true,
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
	}
}
