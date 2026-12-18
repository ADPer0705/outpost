package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

// =============================================================================
// Defaults & path helpers
// =============================================================================

// DefaultListenAddr is the default TCP address for Outpost's Streamable HTTP
// MCP ingress when server.listen is omitted or initialized via [DefaultConfig].
const DefaultListenAddr = "127.0.0.1:30000"

// DefaultConfig constructs a hardened starter [Config] using configDir (for
// master.key, secrets.enc, and audit.key/audit.pub), dataDir (for audit.jsonl
// and tofu.json), and socketPath (for server.admin_socket).
//
// Used by outpost init (internal/cli) and integration/security tests. It starts
// with an empty upstreams map, a deny-by-default dev-standard policy profile
// with no pre-seeded rules, strict_audit_boot enabled, and default-enabled
// TOFU, DLP, Taint, HITL, RateLimit, and AuditSign settings.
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
		Upstreams: map[string]UpstreamConfig{},
		Policies: map[string]PolicyProfile{
			"dev-standard": {
				Default: "deny",
				Rules:   []PolicyRule{},
			},
		},
		Observability: ObservabilityConfig{
			AuditLog: filepath.Join(dataDir, "audit.jsonl"),
		},
		Security: SecurityConfig{
			StrictAuditBoot: true,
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

// DefaultConfigPath resolves the default outpost.yaml path under
// [os.UserConfigDir]/outpost/outpost.yaml, falling back to "outpost.yaml"
// if the user config directory cannot be determined.
func DefaultConfigPath() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "outpost.yaml"
	}
	return filepath.Join(cfgDir, "outpost", "outpost.yaml")
}

// DefaultDataDir returns the default data directory for Outpost on Linux.
//
// Resolution priority:
//   - $XDG_DATA_HOME/outpost when XDG_DATA_HOME is an absolute path
//   - $HOME/.local/share/outpost via [os.UserHomeDir]
func DefaultDataDir() (string, error) {
	if xdgData := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdgData) {
		return filepath.Join(xdgData, "outpost"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "outpost"), nil
}

// DefaultSocketPath returns the default Unix domain socket path for Outpost's
// control plane ($XDG_RUNTIME_DIR/outpost/admin.sock, falling back to
// os.TempDir()/outpost-<uid>/admin.sock).
func DefaultSocketPath() string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(runtimeDir) {
		return filepath.Join(runtimeDir, "outpost", "admin.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d", os.Getuid()), "admin.sock")
}

// DefaultSandboxROBinds returns a fresh slice of standard read-only system
// paths mounted into Bubblewrap sandboxes for stdio upstreams on Linux.
func DefaultSandboxROBinds() []string {
	return []string{
		"/usr", "/lib", "/lib64", "/bin",
		"/etc/ssl", "/etc/pki", "/etc/resolv.conf", "/run/systemd/resolve",
		"/etc/crypto-policies",
		"/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf",
	}
}

// ExpandPath expands a leading ~ or ~/ to the current user's home directory
// and expands $VAR/${VAR} environment references via [os.ExpandEnv]. Empty
// strings are returned unchanged.
//
// Used throughout Outpost (config.Load, config.Save, daemon, cli, transport,
// sandbox, detector, inspector, preflight) because [Load] preserves raw YAML
// paths verbatim.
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

// BoolVal dereferences an optional *bool configuration toggle, returning def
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

// =============================================================================
// Persistence & locking
// =============================================================================

// Load reads the YAML file at path (after [ExpandPath]), decodes a single
// YAML document into a [Config], normalizes nil Upstreams and Policies maps
// to non-nil empty maps, and validates invariants via [Config.Validate].
//
// Used by internal/daemon (at boot and Reload) and internal/cli commands
// (client, policy, secret, tofu, doctor, audit, preflight). Unknown YAML
// fields and trailing YAML documents are rejected. Path values inside the
// returned struct remain unexpanded.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("read config: path must not be empty")
	}
	data, err := os.ReadFile(ExpandPath(path))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config

	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		err := dec.Decode(&cfg)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config yaml: %w", err)
		}
		if err == nil {
			var extra any
			if err := dec.Decode(&extra); err == nil {
				return nil, fmt.Errorf(
					"parse config yaml: multiple YAML documents are not supported",
				)
			} else if !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("parse config yaml: %w", err)
			}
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

// Save validates cfg via [Config.Validate], marshals it to YAML, and writes it
// atomically to path (after [ExpandPath]) via a 0600 temporary file and
// os.Rename, creating parent directories with 0700 permissions if needed.
//
// Used by internal/cli (outpost init, outpost client add, outpost client rm)
// and test fixtures. Callers performing concurrent read-modify-write edits
// against the same outpost.yaml should serialize them via [WithLock].
func Save(path string, cfg *Config) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("save config: path must not be empty")
	}
	if cfg == nil {
		return fmt.Errorf("save config: config is nil")
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate config: %w", err)
	}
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
	// Best-effort directory sync so the atomic rename is durable on Linux.
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// WithLock acquires an exclusive advisory flock on <path>.lock (after
// [ExpandPath]) while running fn, serializing read-modify-write config edits.
func WithLock(path string, fn func() error) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("lock config: path must not be empty")
	}
	if fn == nil {
		return fmt.Errorf("lock config: callback is nil")
	}
	target := ExpandPath(path)
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config lock dir: %w", err)
	}
	lockFile, err := os.OpenFile(target+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open config lock: %w", err)
	}
	defer func() {
		_ = lockFile.Close()
	}()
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
