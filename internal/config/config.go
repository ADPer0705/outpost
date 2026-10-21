// Package config defines Outpost's on-disk YAML configuration: the schema, its
// defaults, validation, and the helpers that load and save it.
//
// The file is the source of truth. Outpost targets home labs, so a plain,
// human-editable, diffable file is preferred over a database; the CLI edits the
// same file for convenience. Agent bearer tokens are stored as Argon2id hashes;
// upstream secrets may use ${VAR} references. Load seeds defaults, decodes and
// validates the file without resolving references; Expanded resolves them for
// the running process. Keeping the two separate means a CLI edit never writes
// expanded secrets back to disk.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/ADPer0705/outpost/internal/security/models"
	"gopkg.in/yaml.v3"
)

// ========== constants ==========

// Transport identifiers for upstream MCP servers.
const (
	TransportStdio = "stdio"
	TransportHTTP  = "http"
)

// Restart policies for supervised upstream servers.
const (
	RestartOnFailure = "on-failure"
	RestartAlways    = "always"
	RestartNever     = "never"
)

// DefaultNamespaceSeparator is the default namespace_separator, joining a
// server name and a feature name (e.g. "github__create_issue").
const DefaultNamespaceSeparator = "__"

// DefaultPath is the config location relative to the user's config directory.
const DefaultPath = "outpost/config.yaml"

// envPrefix prefixes Outpost's environment overrides (e.g. OUTPOST_CONFIG).
const envPrefix = "OUTPOST_"

// ========== validation patterns ==========

// serverNameRe restricts upstream server names. They are embedded in exposed
// resource URIs, so path separators and URI metacharacters are rejected.
var serverNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// namespaceSeparatorRe keeps exposed tool and prompt names within the MCP tool
// name character set.
var namespaceSeparatorRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// agentNameRe restricts agent names. They never appear in URIs, so dots are
// allowed.
var agentNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ========== types ==========

// Config is the root configuration document.
//
// MCP protocol revisions are negotiated by the Go MCP SDK with each peer;
// there is deliberately no per-instance version configuration.
type Config struct {
	// Listen configures the agent-facing transports.
	Listen Listen `yaml:"listen"`
	// NamespaceSeparator joins a server name and a feature name.
	NamespaceSeparator string `yaml:"namespace_separator"`
	// Agents are the identities allowed to use the agent-facing interface. Their
	// bearer tokens are stored as hashes. When empty, the HTTP interface is
	// unauthenticated.
	Agents []Agent `yaml:"agents"`
	// Servers are the upstream MCP servers Outpost bridges, keyed by name.
	Servers map[string]*Server `yaml:"servers"`
	// Logging controls local logging and the audit trail.
	Logging Logging `yaml:"logging"`
	// Metrics controls the Prometheus exposition endpoint.
	Metrics Metrics `yaml:"metrics"`
	// Security configures the mandatory security layers. Prompt-injection
	// inspection is always on; the only optional part is local OCR.
	Security Security `yaml:"security"`
}

// Listen configures the agent-facing transports.
type Listen struct {
	// HTTP is the bind address of the Streamable HTTP endpoint.
	HTTP string `yaml:"http"`
	// Path is the HTTP path the MCP endpoint is served from.
	Path string `yaml:"path"`
	// Stdio serves MCP over stdin/stdout instead of HTTP, for a single local
	// client.
	Stdio bool `yaml:"stdio"`
}

// Agent identifies an MCP client allowed to use Outpost. Only the token hash
// is stored; the raw bearer token is shown once when the agent is created.
type Agent struct {
	// Name is the unique identity reported in logs and audit records.
	Name string `yaml:"name"`
	// TokenHash is the Argon2id PHC hash of the bearer token.
	TokenHash string `yaml:"token_hash"`
}

// Server describes one upstream MCP server. Transport selects which fields
// apply; it is inferred from Command or URL when empty.
type Server struct {
	// Enabled controls whether Outpost connects to this server.
	Enabled   bool   `yaml:"enabled"`
	Transport string `yaml:"transport"`

	// stdio transport.
	Command string            `yaml:"command,omitempty"`
	Args    []string          `yaml:"args,omitempty"`
	Env     map[string]string `yaml:"env,omitempty"`
	Dir     string            `yaml:"dir,omitempty"`

	// http transport.
	URL     string            `yaml:"url,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`

	// Restart is the supervisor policy for this server.
	Restart string `yaml:"restart,omitempty"`

	// Timeout bounds a single upstream request.
	Timeout Duration `yaml:"timeout,omitempty"`
}

// Logging controls logging sinks.
type Logging struct {
	// Level is one of debug, info, warn, error.
	Level string `yaml:"level"`
	// Format is "json" or "text".
	Format string `yaml:"format"`
	// File, when set, receives structured logs in addition to stderr.
	File string `yaml:"file,omitempty"`
	// AuditFile is the JSONL audit trail path; it defaults to a sibling of the
	// config file.
	AuditFile string `yaml:"audit_file,omitempty"`
}

// Metrics controls the Prometheus exposition endpoint.
type Metrics struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

// Security configures Outpost's security layers.
type Security struct {
	// PromptInjection configures the mandatory prompt-injection detector. There
	// is deliberately no enabled field.
	PromptInjection PromptInjection `yaml:"prompt_injection"`
	// OCR optionally enables local image text extraction. Images are blocked
	// when OCR is disabled or fails.
	OCR OCR `yaml:"ocr"`
}

// PromptInjection configures the local ONNX prompt-injection detector. There
// is deliberately no enabled field: inspection is mandatory.
type PromptInjection struct {
	// Model is the pinned classifier from Outpost's model manifest. Artifacts
	// are installed with "outpost models pull"; Outpost never downloads them
	// on its own.
	Model string `yaml:"model"`
	// Variant selects the artifact precision, fp32 or int8.
	Variant string `yaml:"variant"`
	// ModelDir overrides the model cache with a directory that contains
	// model.onnx and tokenizer.json.
	ModelDir string `yaml:"model_dir,omitempty"`
	// Timeout bounds one detector request.
	Timeout Duration `yaml:"timeout"`
	// ProbeTimeout bounds detector startup and health probes.
	ProbeTimeout Duration `yaml:"probe_timeout"`
}

// OCR configures the optional local Tesseract extractor.
type OCR struct {
	Enabled   bool     `yaml:"enabled"`
	Command   string   `yaml:"command"`
	Languages string   `yaml:"languages"`
	Timeout   Duration `yaml:"timeout"`
}

// ========== duration ==========

// Duration is a time.Duration that unmarshals from a Go duration string
// ("30s", "1m") or an integer number of seconds, and marshals back as a
// duration string.
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var raw any
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch v := raw.(type) {
	case int:
		seconds, err := durationFromSeconds(float64(v))
		if err != nil {
			return err
		}
		*d = seconds
	case float64:
		seconds, err := durationFromSeconds(v)
		if err != nil {
			return err
		}
		*d = seconds
	case string:
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", v, err)
		}
		*d = Duration(parsed)
	case nil:
		*d = 0
	default:
		return fmt.Errorf("invalid duration value %v", raw)
	}
	return nil
}

func durationFromSeconds(v float64) (Duration, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("invalid duration value %v", v)
	}
	maxSeconds := float64(math.MaxInt64) / float64(time.Second)
	minSeconds := float64(math.MinInt64) / float64(time.Second)
	if v > maxSeconds || v < minSeconds {
		return 0, fmt.Errorf("duration value %v seconds is out of range", v)
	}
	return Duration(v * float64(time.Second)), nil
}

// MarshalYAML implements yaml.Marshaler. A zero duration marshals as null.
func (d Duration) MarshalYAML() (any, error) {
	if d == 0 {
		return nil, nil
	}
	return time.Duration(d).String(), nil
}

// Std returns the duration as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// ========== defaults ==========

// Default returns a config with home-lab defaults for every field that has one.
func Default() *Config {
	return &Config{
		Listen: Listen{
			HTTP: "127.0.0.1:8090",
			Path: "/mcp",
		},
		NamespaceSeparator: DefaultNamespaceSeparator,
		Servers:            map[string]*Server{},
		Logging: Logging{
			Level:  "info",
			Format: "json",
		},
		Metrics: Metrics{
			Enabled: true,
			Path:    "/metrics",
		},
		Security: Security{
			PromptInjection: PromptInjection{
				Model:        models.DefaultModel,
				Variant:      models.DefaultVariant,
				Timeout:      Duration(15 * time.Second),
				ProbeTimeout: Duration(5 * time.Second),
			},
			OCR: OCR{
				Enabled:   false,
				Command:   "tesseract",
				Languages: "eng",
				Timeout:   Duration(20 * time.Second),
			},
		},
	}
}

// ========== paths ==========

// Path resolves the config file location: the explicit argument, then
// $OUTPOST_CONFIG, then $XDG_CONFIG_HOME/outpost/config.yaml.
func Path(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if env := os.Getenv(envPrefix + "CONFIG"); env != "" {
		return env, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolving user config dir: %w", err)
	}
	return filepath.Join(base, DefaultPath), nil
}

// AuditPath resolves the audit trail location: Logging.AuditFile when set,
// otherwise "audit.jsonl" beside the config file. configPath is the path the
// config was loaded from.
func (c *Config) AuditPath(configPath string) (string, error) {
	if c.Logging.AuditFile != "" {
		return expandEnv(c.Logging.AuditFile), nil
	}
	resolved, err := Path(configPath)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(resolved), "audit.jsonl"), nil
}

// ========== loading and saving ==========

// Load reads, normalizes and validates the config at path. When the file is
// missing it returns the defaults unless mustExist is true.
//
// Environment references are deliberately left untouched. Call Expanded to
// obtain the runtime configuration with ${VAR} references resolved.
func Load(path string, mustExist bool) (*Config, error) {
	resolved, err := Path(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		if os.IsNotExist(err) && !mustExist {
			return Default(), nil
		}
		return nil, fmt.Errorf("reading config %s: %w", resolved, err)
	}
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", resolved, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", resolved, err)
	} else if err == nil {
		return nil, fmt.Errorf("parsing config %s: multiple YAML documents are not supported", resolved)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", resolved, err)
	}
	return cfg, nil
}

// Expanded returns a deep copy of c with ${VAR} references resolved in fields
// that may contain secrets or environment-specific paths. The receiver is not
// modified, so a configuration loaded from disk can be saved again without
// replacing references with their current values.
func (c *Config) Expanded() *Config {
	clone := *c
	clone.Agents = append([]Agent(nil), c.Agents...)
	clone.Servers = make(map[string]*Server, len(c.Servers))
	for name, s := range c.Servers {
		if s == nil {
			continue
		}
		cp := *s
		cp.Command = expandEnv(cp.Command)
		cp.Args = append([]string(nil), cp.Args...)
		for i := range cp.Args {
			cp.Args[i] = expandEnv(cp.Args[i])
		}
		cp.Dir = expandEnv(cp.Dir)
		cp.URL = expandEnv(cp.URL)
		if cp.Env != nil {
			cp.Env = make(map[string]string, len(s.Env))
			for k, v := range s.Env {
				cp.Env[k] = expandEnv(v)
			}
		}
		if cp.Headers != nil {
			cp.Headers = make(map[string]string, len(s.Headers))
			for k, v := range s.Headers {
				cp.Headers[k] = expandEnv(v)
			}
		}
		clone.Servers[name] = &cp
	}
	clone.Logging.File = expandEnv(c.Logging.File)
	clone.Logging.AuditFile = expandEnv(c.Logging.AuditFile)
	clone.Security.PromptInjection.ModelDir = expandEnv(c.Security.PromptInjection.ModelDir)
	clone.Security.OCR.Command = expandEnv(c.Security.OCR.Command)
	clone.Security.OCR.Languages = expandEnv(c.Security.OCR.Languages)
	return &clone
}

// expandEnv resolves only ${NAME} references. A bare $NAME is left alone, as
// is a malformed or unknown reference; unset but syntactically valid names
// expand to the empty string.
func expandEnv(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end >= 0 {
				name := s[i+2 : i+2+end]
				if validEnvName(name) {
					b.WriteString(os.Getenv(name))
					i += end + 3
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

// Save writes c to path, creating parent directories. It is written 0600
// because it may contain token hashes and upstream secrets.
func (c *Config) Save(path string) error {
	resolved, err := Path(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(resolved), 0o700); err != nil {
		return fmt.Errorf("creating config directory: %w", err)
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}
	tmp := resolved + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	if err := os.Rename(tmp, resolved); err != nil {
		return fmt.Errorf("replacing config: %w", err)
	}
	return nil
}

// ========== normalization ==========

// applyDefaults fills in zero-valued fields so a sparse file stays valid, and
// derives Transport from Command or URL.
func (c *Config) applyDefaults() {
	def := Default()
	if c.Listen.HTTP == "" {
		c.Listen.HTTP = def.Listen.HTTP
	}
	if c.Listen.Path == "" {
		c.Listen.Path = def.Listen.Path
	}
	if !strings.HasPrefix(c.Listen.Path, "/") {
		c.Listen.Path = "/" + c.Listen.Path
	}
	if c.NamespaceSeparator == "" {
		c.NamespaceSeparator = def.NamespaceSeparator
	}
	if c.Servers == nil {
		c.Servers = map[string]*Server{}
	}
	if c.Logging.Level == "" {
		c.Logging.Level = def.Logging.Level
	}
	if c.Logging.Format == "" {
		c.Logging.Format = def.Logging.Format
	}
	if c.Metrics.Path == "" {
		c.Metrics.Path = def.Metrics.Path
	}
	if !strings.HasPrefix(c.Metrics.Path, "/") {
		c.Metrics.Path = "/" + c.Metrics.Path
	}
	if c.Security.PromptInjection.Model == "" {
		c.Security.PromptInjection.Model = def.Security.PromptInjection.Model
	}
	if c.Security.PromptInjection.Variant == "" {
		c.Security.PromptInjection.Variant = def.Security.PromptInjection.Variant
	}
	if c.Security.PromptInjection.Timeout == 0 {
		c.Security.PromptInjection.Timeout = def.Security.PromptInjection.Timeout
	}
	if c.Security.PromptInjection.ProbeTimeout == 0 {
		c.Security.PromptInjection.ProbeTimeout = def.Security.PromptInjection.ProbeTimeout
	}
	if c.Security.OCR.Command == "" {
		c.Security.OCR.Command = def.Security.OCR.Command
	}
	if c.Security.OCR.Languages == "" {
		c.Security.OCR.Languages = def.Security.OCR.Languages
	}
	if c.Security.OCR.Timeout == 0 {
		c.Security.OCR.Timeout = def.Security.OCR.Timeout
	}
	for _, s := range c.Servers {
		if s == nil {
			continue
		}
		if s.Transport == "" {
			switch {
			case s.Command != "":
				s.Transport = TransportStdio
			case s.URL != "":
				s.Transport = TransportHTTP
			}
		}
		if s.Restart == "" {
			s.Restart = RestartOnFailure
		}
		if s.Timeout == 0 {
			s.Timeout = Duration(60 * time.Second)
		}
	}
}

// ========== validation ==========

// ValidateHTTPURL checks that raw is an absolute http or https URL with a
// hostname. Values containing ${VAR} references are accepted without further
// checking because Load validates the unexpanded document; server.New validates
// the expanded runtime config again.
func ValidateHTTPURL(raw string) error {
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("invalid url %q: whitespace is not allowed", raw)
	}
	if strings.Contains(raw, "${") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid url %q: scheme must be http or https", raw)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("invalid url %q: host is required", raw)
	}
	return nil
}

// Validate checks the config for structural errors, such as a malformed name
// or a transport missing its required fields.
func (c *Config) Validate() error {
	if c.NamespaceSeparator == "" {
		return fmt.Errorf("namespace_separator must not be empty")
	}
	if !namespaceSeparatorRe.MatchString(c.NamespaceSeparator) {
		return fmt.Errorf("namespace_separator must contain only letters, digits, '_', '-' or '.'")
	}
	model, err := models.Lookup(c.Security.PromptInjection.Model)
	if err != nil {
		return fmt.Errorf("security.prompt_injection.model: %w", err)
	}
	if _, err := model.Variant(c.Security.PromptInjection.Variant); err != nil {
		return fmt.Errorf("security.prompt_injection.variant: %w", err)
	}
	if c.Security.PromptInjection.Timeout <= 0 {
		return fmt.Errorf("security.prompt_injection.timeout must be greater than zero")
	}
	if c.Security.PromptInjection.ProbeTimeout <= 0 {
		return fmt.Errorf("security.prompt_injection.probe_timeout must be greater than zero")
	}
	if c.Security.OCR.Enabled {
		if strings.TrimSpace(c.Security.OCR.Command) == "" {
			return fmt.Errorf("security.ocr.command must not be empty when OCR is enabled")
		}
		if strings.TrimSpace(c.Security.OCR.Languages) == "" {
			return fmt.Errorf("security.ocr.languages must not be empty when OCR is enabled")
		}
		if c.Security.OCR.Timeout <= 0 {
			return fmt.Errorf("security.ocr.timeout must be greater than zero")
		}
	}
	seenAgents := map[string]bool{}
	for i, a := range c.Agents {
		if !agentNameRe.MatchString(a.Name) {
			return fmt.Errorf("agents[%d]: invalid name %q", i, a.Name)
		}
		if len(a.Name) > credential.MaxAgentNameLength {
			return fmt.Errorf("agents[%d]: name exceeds %d bytes", i, credential.MaxAgentNameLength)
		}
		if seenAgents[a.Name] {
			return fmt.Errorf("agents[%d]: duplicate name %q", i, a.Name)
		}
		seenAgents[a.Name] = true
		if a.TokenHash == "" {
			return fmt.Errorf("agent %q: token_hash must not be empty", a.Name)
		}
		if err := credential.ValidateHash(a.TokenHash); err != nil {
			return fmt.Errorf("agent %q: invalid token_hash: %w", a.Name, err)
		}
	}
	for name, s := range c.Servers {
		if !serverNameRe.MatchString(name) {
			return fmt.Errorf("server %q: invalid name (allowed: letters, digits, _ and -)", name)
		}
		if s == nil {
			return fmt.Errorf("server %q: empty definition", name)
		}
		if s.Timeout.Std() < 0 {
			return fmt.Errorf("server %q: timeout must not be negative", name)
		}
		switch s.Transport {
		case TransportStdio:
			if s.Command == "" {
				return fmt.Errorf("server %q: stdio transport requires a command", name)
			}
		case TransportHTTP:
			if s.URL == "" {
				return fmt.Errorf("server %q: http transport requires a url", name)
			}
			if err := ValidateHTTPURL(s.URL); err != nil {
				return fmt.Errorf("server %q: %w", name, err)
			}
		default:
			return fmt.Errorf("server %q: unknown transport %q", name, s.Transport)
		}
		switch s.Restart {
		case "", RestartOnFailure, RestartAlways, RestartNever:
		default:
			return fmt.Errorf("server %q: invalid restart policy %q", name, s.Restart)
		}
	}
	return nil
}

// ========== helpers ==========

// ServerNames returns the configured server names sorted.
func (c *Config) ServerNames() []string {
	names := make([]string, 0, len(c.Servers))
	for name := range c.Servers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Redacted returns a copy with agent token hashes and server secret values
// masked, suitable for logging. The receiver is not modified.
func (c *Config) Redacted() *Config {
	clone := *c
	clone.Agents = make([]Agent, len(c.Agents))
	for i, a := range c.Agents {
		clone.Agents[i] = Agent{Name: a.Name, TokenHash: redact(a.TokenHash)}
	}
	servers := make(map[string]*Server, len(c.Servers))
	for name, s := range c.Servers {
		if s == nil {
			continue
		}
		cp := *s
		if len(s.Env) > 0 {
			cp.Env = make(map[string]string, len(s.Env))
			for k, v := range s.Env {
				cp.Env[k] = redact(v)
			}
		}
		if len(s.Headers) > 0 {
			cp.Headers = make(map[string]string, len(s.Headers))
			for k, v := range s.Headers {
				cp.Headers[k] = redact(v)
			}
		}
		servers[name] = &cp
	}
	clone.Servers = servers
	return &clone
}

// redact masks a secret, keeping at most its first two characters.
func redact(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return s[:2] + "…" + "****"
}
