// Package config defines Outpost's on-disk YAML configuration: the schema, its
// defaults, validation, and the helpers that load and save it.
//
// The file is the source of truth. Outpost targets home labs, so a plain,
// human-editable, diffable file is preferred over a database; the CLI edits the
// same file for convenience. Agent bearer tokens are stored as Argon2id hashes;
// upstream credentials are declared as external env/file sources and referenced
// with ${credential:NAME}; OAuth tokens live in separate per-server files. Load
// seeds defaults, decodes and validates the file without resolving references;
// Expanded resolves them for the running process. Keeping the two separate means
// a CLI edit never writes expanded secrets back to disk.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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

// Credential sources supported by the declarative credential layer.
const (
	CredentialSourceEnv  = "env"
	CredentialSourceFile = "file"
)

// Upstream authentication modes.
const (
	AuthTypeBearer = "bearer"
	AuthTypeOAuth  = "oauth"
)

// DefaultOAuthDir is the directory, relative to the config file, holding
// per-server OAuth token files.
const DefaultOAuthDir = "oauth"

// Capability-integrity modes.
const (
	CapabilityModeEnforce = "enforce"
	CapabilityModeObserve = "observe"
)

// Initial-trust policies for a server with no capability baseline.
const (
	CapabilityInitialTOFU   = "tofu"
	CapabilityInitialManual = "manual"
)

// OS sandbox modes for stdio upstreams and network modes inside the sandbox.
const (
	SandboxModeEnforce      = "enforce"
	SandboxModeOff          = "off"
	SandboxNetworkNone      = "none"
	SandboxNetworkHost      = "host"
	DefaultSandboxOpenFiles = 4096
	DefaultSandboxTmpfsMB   = 256
	DefaultSandboxShmMB     = 64
)

// Authorization decisions and capability kinds.
const (
	AuthorizationAllow = "allow"
	AuthorizationDeny  = "deny"

	AuthorizationKindTool     = "tool"
	AuthorizationKindPrompt   = "prompt"
	AuthorizationKindResource = "resource"
	AuthorizationKindTemplate = "template"
	AuthorizationKindServer   = "server"

	// AuthorizationServerOutpost is the pseudo-server for Outpost's built-in
	// discovery and refresh tools. It is never an upstream server name.
	AuthorizationServerOutpost = "outpost"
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
	// Credentials declare where upstream secrets can be resolved from. Values
	// are never stored in this file; servers reference these declarations with
	// ${credential:name}.
	Credentials map[string]*Credential `yaml:"credentials,omitempty"`
	// Servers are the upstream MCP servers Outpost bridges, keyed by name.
	Servers map[string]*Server `yaml:"servers"`
	// Sandbox configures the OS-level isolation applied to stdio servers.
	Sandbox Sandbox `yaml:"sandbox,omitempty"`
	// Logging controls local logging and the audit trail.
	Logging Logging `yaml:"logging"`
	// Metrics controls the Prometheus exposition endpoint.
	Metrics Metrics `yaml:"metrics"`
	// Security configures the mandatory security layers. Prompt-injection
	// inspection is always on; the only optional part is local OCR.
	Security Security `yaml:"security"`
	// Authorization decides which capabilities each principal may discover and
	// use. It is always active; the default is deny.
	Authorization Authorization `yaml:"authorization"`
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

// Credential declares where a secret lives. It deliberately contains only a
// source description; Outpost resolves the value at connection time and never
// writes it back to the configuration.
type Credential struct {
	// Source is "env" or "file".
	Source string `yaml:"source"`
	// Name is the environment variable name for source "env".
	Name string `yaml:"name,omitempty"`
	// Path is the secret file path for source "file". Relative paths are
	// rejected so a working-directory change cannot redirect a credential.
	Path string `yaml:"path,omitempty"`
}

// Auth configures how Outpost authenticates to an HTTP upstream MCP server.
// The zero value means no authentication; custom authentication can instead be
// expressed with headers.
type Auth struct {
	// Type is "bearer" or "oauth". Empty means no authentication.
	Type string `yaml:"type,omitempty"`
	// Token is exactly one ${credential:name} reference for bearer auth.
	Token string `yaml:"token,omitempty"`
	// ClientID optionally pre-registers an OAuth client. When empty, Outpost
	// attempts dynamic client registration.
	ClientID string `yaml:"client_id,omitempty"`
	// ClientSecret is exactly one ${credential:name} reference for a
	// confidential OAuth client.
	ClientSecret string `yaml:"client_secret,omitempty"`
	// Scopes optionally overrides the scopes discovered from the server.
	Scopes []string `yaml:"scopes,omitempty"`
	// RedirectURL is the loopback callback used by "outpost auth login". When
	// empty, Outpost chooses an ephemeral loopback port.
	RedirectURL string `yaml:"redirect_url,omitempty"`
	// TokenFile overrides the per-server OAuth token path. Relative paths are
	// resolved against the config file's directory.
	TokenFile string `yaml:"token_file,omitempty"`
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
	// Auth selects structured upstream authentication. When empty, headers may
	// still carry a custom Authorization value for backward compatibility.
	Auth Auth `yaml:"auth,omitempty"`

	// Restart is the supervisor policy for this server.
	Restart string `yaml:"restart,omitempty"`

	// Timeout bounds a single upstream request.
	Timeout Duration `yaml:"timeout,omitempty"`

	// Sandbox overrides the global OS sandbox policy for this stdio server.
	Sandbox *Sandbox `yaml:"sandbox,omitempty"`
}

// Sandbox configures OS-level isolation for stdio servers. The top-level value
// supplies defaults; a server-level value overrides mode and network and can
// add filesystem grants and resource limits.
type Sandbox struct {
	// Mode is "enforce" or "off". Empty inherits the parent value.
	Mode string `yaml:"mode,omitempty"`
	// Network is "none" (private loopback only) or "host". Empty inherits.
	Network string `yaml:"network,omitempty"`
	// Env adds explicitly inherited host environment variables.
	Env SandboxEnv `yaml:"env,omitempty"`
	// Read adds read-only host paths. Only valid on a server.
	Read []string `yaml:"read,omitempty"`
	// Write adds read-write host paths. Only valid on a server.
	Write []string `yaml:"write,omitempty"`
	// Limits configures optional per-process resource limits.
	Limits SandboxLimits `yaml:"limits,omitempty"`
}

// SandboxEnv configures environment inheritance for a sandboxed server.
type SandboxEnv struct {
	// Inherit lists exact host environment variable names to pass through.
	Inherit []string `yaml:"inherit,omitempty"`
}

// SandboxLimits configures optional rlimits inside the sandbox. A zero value
// disables the limit, except open_files which defaults to 4096.
type SandboxLimits struct {
	CPUSeconds int64 `yaml:"cpu_seconds,omitempty"`
	FileSizeMB int64 `yaml:"file_size_mb,omitempty"`
	OpenFiles  int64 `yaml:"open_files,omitempty"`
	MemoryMB   int64 `yaml:"memory_mb,omitempty"`
	Processes  int64 `yaml:"processes,omitempty"`
	TmpfsMB    int64 `yaml:"tmpfs_mb,omitempty"`
	ShmMB      int64 `yaml:"shm_mb,omitempty"`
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
	// CapabilityIntegrity pins upstream capability definitions and quarantines
	// untrusted additions or changes.
	CapabilityIntegrity CapabilityIntegrity `yaml:"capability_integrity"`
}

// CapabilityIntegrity configures capability pinning for upstream servers.
type CapabilityIntegrity struct {
	// Mode is "enforce" (quarantine untrusted items) or "observe" (record
	// changes but keep them exposed).
	Mode string `yaml:"mode"`
	// InitialTrust is "tofu" or "manual" for a server with no baseline.
	InitialTrust string `yaml:"initial_trust"`
}

// Authorization is the per-principal capability policy. The zero value means
// deny everything; applyDefaults fills in the explicit deny default.
type Authorization struct {
	// Default is the decision for a principal with no matching rule or
	// principal-level default. It is "deny" unless explicitly set to "allow".
	Default string `yaml:"default"`
	// Roles define reusable allow and deny rules.
	Roles map[string]*AuthorizationRole `yaml:"roles,omitempty"`
	// Agents assigns roles and rules to configured agent identities, keyed by
	// agent name.
	Agents map[string]*AuthorizationPrincipal `yaml:"agents,omitempty"`
	// Stdio configures the local stdio transport principal. Its name is always
	// "stdio"; there is no bearer token on that transport.
	Stdio *AuthorizationPrincipal `yaml:"stdio,omitempty"`
	// Anonymous configures unauthenticated HTTP requests. It is only reachable
	// when no agents are configured.
	Anonymous *AuthorizationPrincipal `yaml:"anonymous,omitempty"`
}

// AuthorizationRole is a reusable set of allow and deny rules.
type AuthorizationRole struct {
	Allow []AuthorizationRule `yaml:"allow,omitempty"`
	Deny  []AuthorizationRule `yaml:"deny,omitempty"`
}

// AuthorizationPrincipal assigns roles and additional rules to one principal.
// Roles and direct rules are merged; a deny always wins.
type AuthorizationPrincipal struct {
	// Default overrides the global default for this principal.
	Default string `yaml:"default,omitempty"`
	// Roles are names of entries in Authorization.Roles.
	Roles []string `yaml:"roles,omitempty"`
	// Allow and Deny are direct rules for this principal.
	Allow []AuthorizationRule `yaml:"allow,omitempty"`
	Deny  []AuthorizationRule `yaml:"deny,omitempty"`
}

// AuthorizationRule matches capabilities by server, kind and name. An empty
// kinds or names list matches all kinds or all names. Server "*" matches every
// upstream server but not Outpost's built-in "outpost" capabilities.
type AuthorizationRule struct {
	// Server is an upstream server name, "outpost" for built-ins, or "*".
	Server string `yaml:"server"`
	// Kinds restricts the rule to tool, prompt, resource, template or server.
	Kinds []string `yaml:"kinds,omitempty"`
	// Names restricts the rule to exposed (namespaced) names or resource URIs.
	// Each entry may contain "*" wildcards.
	Names []string `yaml:"names,omitempty"`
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
		Credentials:        map[string]*Credential{},
		Servers:            map[string]*Server{},
		Logging: Logging{
			Level:  "info",
			Format: "json",
		},
		Metrics: Metrics{
			Enabled: true,
			Path:    "/metrics",
		},
		Authorization: Authorization{
			Default: AuthorizationDeny,
		},
		Sandbox: Sandbox{
			Mode:    SandboxModeEnforce,
			Network: SandboxNetworkNone,
			Limits: SandboxLimits{
				TmpfsMB: DefaultSandboxTmpfsMB,
				ShmMB:   DefaultSandboxShmMB,
			},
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
			CapabilityIntegrity: CapabilityIntegrity{
				Mode:         CapabilityModeEnforce,
				InitialTrust: CapabilityInitialTOFU,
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
	clone.Credentials = make(map[string]*Credential, len(c.Credentials))
	for name, cred := range c.Credentials {
		if cred == nil {
			clone.Credentials[name] = nil
			continue
		}
		cp := *cred
		cp.Path = expandEnv(cp.Path)
		clone.Credentials[name] = &cp
	}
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
		cp.Auth = s.Auth
		cp.Auth.Scopes = append([]string(nil), s.Auth.Scopes...)
		cp.Auth.Token = expandEnv(cp.Auth.Token)
		cp.Auth.ClientID = expandEnv(cp.Auth.ClientID)
		cp.Auth.ClientSecret = expandEnv(cp.Auth.ClientSecret)
		cp.Auth.RedirectURL = expandEnv(cp.Auth.RedirectURL)
		cp.Auth.TokenFile = expandEnv(cp.Auth.TokenFile)
		if s.Sandbox != nil {
			sandbox := cloneSandbox(*s.Sandbox)
			cp.Sandbox = &sandbox
		}
		clone.Servers[name] = &cp
	}
	clone.Logging.File = expandEnv(c.Logging.File)
	clone.Logging.AuditFile = expandEnv(c.Logging.AuditFile)
	clone.Security.PromptInjection.ModelDir = expandEnv(c.Security.PromptInjection.ModelDir)
	clone.Security.OCR.Command = expandEnv(c.Security.OCR.Command)
	clone.Security.OCR.Languages = expandEnv(c.Security.OCR.Languages)
	clone.Authorization = cloneAuthorization(c.Authorization)
	clone.Sandbox = cloneSandbox(c.Sandbox)
	return &clone
}

func cloneSandbox(s Sandbox) Sandbox {
	clone := s
	clone.Env.Inherit = append([]string(nil), s.Env.Inherit...)
	clone.Read = expandPaths(s.Read)
	clone.Write = expandPaths(s.Write)
	return clone
}

func expandPaths(paths []string) []string {
	if paths == nil {
		return nil
	}
	out := make([]string, len(paths))
	for i, path := range paths {
		out[i] = expandEnv(path)
	}
	return out
}

// cloneAuthorization makes a deep copy of the policy so the runtime view cannot
// mutate the document retained by the CLI or a caller.
func cloneAuthorization(a Authorization) Authorization {
	clone := Authorization{Default: a.Default}
	if a.Roles != nil {
		clone.Roles = make(map[string]*AuthorizationRole, len(a.Roles))
		for name, role := range a.Roles {
			if role == nil {
				clone.Roles[name] = nil
				continue
			}
			clone.Roles[name] = &AuthorizationRole{
				Allow: cloneAuthorizationRules(role.Allow),
				Deny:  cloneAuthorizationRules(role.Deny),
			}
		}
	}
	if a.Agents != nil {
		clone.Agents = make(map[string]*AuthorizationPrincipal, len(a.Agents))
		for name, principal := range a.Agents {
			clone.Agents[name] = cloneAuthorizationPrincipal(principal)
		}
	}
	clone.Stdio = cloneAuthorizationPrincipal(a.Stdio)
	clone.Anonymous = cloneAuthorizationPrincipal(a.Anonymous)
	return clone
}

func cloneAuthorizationPrincipal(p *AuthorizationPrincipal) *AuthorizationPrincipal {
	if p == nil {
		return nil
	}
	return &AuthorizationPrincipal{
		Default: p.Default,
		Roles:   append([]string(nil), p.Roles...),
		Allow:   cloneAuthorizationRules(p.Allow),
		Deny:    cloneAuthorizationRules(p.Deny),
	}
}

func cloneAuthorizationRules(rules []AuthorizationRule) []AuthorizationRule {
	if rules == nil {
		return nil
	}
	out := make([]AuthorizationRule, len(rules))
	for i, rule := range rules {
		out[i] = AuthorizationRule{
			Server: rule.Server,
			Kinds:  append([]string(nil), rule.Kinds...),
			Names:  append([]string(nil), rule.Names...),
		}
	}
	return out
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
	dir := filepath.Dir(resolved)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating config directory: %w", err)
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}

	// Use a unique temporary file in the same directory so replacement is
	// atomic and a leftover 0644 temp file from an earlier run cannot expose
	// the new contents.
	tmp, err := os.CreateTemp(dir, ".outpost-config-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary config file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("setting config permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("writing config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("syncing config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing config: %w", err)
	}
	if err := os.Rename(tmpName, resolved); err != nil {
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
	if c.Credentials == nil {
		c.Credentials = map[string]*Credential{}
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
	if c.Security.CapabilityIntegrity.Mode == "" {
		c.Security.CapabilityIntegrity.Mode = def.Security.CapabilityIntegrity.Mode
	}
	if c.Security.CapabilityIntegrity.InitialTrust == "" {
		c.Security.CapabilityIntegrity.InitialTrust = def.Security.CapabilityIntegrity.InitialTrust
	}
	if c.Authorization.Default == "" {
		c.Authorization.Default = def.Authorization.Default
	}
	if c.Sandbox.Mode == "" {
		c.Sandbox.Mode = def.Sandbox.Mode
	}
	if c.Sandbox.Network == "" {
		c.Sandbox.Network = def.Sandbox.Network
	}
	if c.Sandbox.Limits.TmpfsMB == 0 {
		c.Sandbox.Limits.TmpfsMB = def.Sandbox.Limits.TmpfsMB
	}
	if c.Sandbox.Limits.ShmMB == 0 {
		c.Sandbox.Limits.ShmMB = def.Sandbox.Limits.ShmMB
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
		return fmt.Errorf("invalid url: whitespace is not allowed")
	}
	if strings.Contains(raw, "${") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("invalid url %q: scheme must be http or https", RedactURL(raw))
	}
	if u.Hostname() == "" {
		return fmt.Errorf("invalid url %q: host is required", RedactURL(raw))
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
	if err := rejectCredentialRef("namespace_separator", c.NamespaceSeparator); err != nil {
		return err
	}
	if err := rejectCredentialRef("listen.http", c.Listen.HTTP); err != nil {
		return err
	}
	if err := rejectCredentialRef("listen.path", c.Listen.Path); err != nil {
		return err
	}
	if err := rejectCredentialRef("metrics.path", c.Metrics.Path); err != nil {
		return err
	}
	if err := rejectCredentialRef("logging.file", c.Logging.File); err != nil {
		return err
	}
	if err := rejectCredentialRef("logging.audit_file", c.Logging.AuditFile); err != nil {
		return err
	}
	if err := rejectCredentialRef("logging.level", c.Logging.Level); err != nil {
		return err
	}
	if err := rejectCredentialRef("logging.format", c.Logging.Format); err != nil {
		return err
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
	if err := rejectCredentialRef("security.prompt_injection.model_dir", c.Security.PromptInjection.ModelDir); err != nil {
		return err
	}
	if err := rejectCredentialRef("security.ocr.command", c.Security.OCR.Command); err != nil {
		return err
	}
	if err := rejectCredentialRef("security.ocr.languages", c.Security.OCR.Languages); err != nil {
		return err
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
	if err := rejectCredentialRef("security.capability_integrity.mode", c.Security.CapabilityIntegrity.Mode); err != nil {
		return err
	}
	if err := rejectCredentialRef("security.capability_integrity.initial_trust", c.Security.CapabilityIntegrity.InitialTrust); err != nil {
		return err
	}
	switch c.Security.CapabilityIntegrity.Mode {
	case CapabilityModeEnforce, CapabilityModeObserve:
	default:
		return fmt.Errorf("security.capability_integrity.mode must be %q or %q", CapabilityModeEnforce, CapabilityModeObserve)
	}
	switch c.Security.CapabilityIntegrity.InitialTrust {
	case CapabilityInitialTOFU, CapabilityInitialManual:
	default:
		return fmt.Errorf("security.capability_integrity.initial_trust must be %q or %q", CapabilityInitialTOFU, CapabilityInitialManual)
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

	declared := make(map[string]bool, len(c.Credentials))
	credentialEnv := make(map[string]bool)
	for _, name := range c.credentialNames() {
		cred := c.Credentials[name]
		if !credential.ValidName(name) {
			return fmt.Errorf("credential %q: invalid name (allowed: letters, digits, _, . and -, starting with a letter or digit)", name)
		}
		if len(name) > credential.MaxCredentialNameLength {
			return fmt.Errorf("credential %q: name exceeds %d bytes", name, credential.MaxCredentialNameLength)
		}
		if cred == nil {
			return fmt.Errorf("credential %q: empty definition", name)
		}
		if err := rejectCredentialRef("credential "+name+" name", name); err != nil {
			return err
		}
		if err := rejectCredentialRef("credential "+name+" path", cred.Path); err != nil {
			return err
		}
		switch cred.Source {
		case CredentialSourceEnv:
			if cred.Path != "" {
				return fmt.Errorf("credential %q: path is not valid for source env", name)
			}
			if !validEnvName(cred.Name) {
				return fmt.Errorf("credential %q: invalid environment variable name %q", name, cred.Name)
			}
			credentialEnv[cred.Name] = true
		case CredentialSourceFile:
			if cred.Name != "" {
				return fmt.Errorf("credential %q: name is not valid for source file", name)
			}
			if cred.Path == "" {
				return fmt.Errorf("credential %q: file source requires a path", name)
			}
			if strings.TrimSpace(cred.Path) != cred.Path {
				return fmt.Errorf("credential %q: file path must not have leading or trailing whitespace", name)
			}
			if !strings.Contains(cred.Path, "${") && !filepath.IsAbs(cred.Path) {
				return fmt.Errorf("credential %q: file path must be absolute or use a ${VAR} reference", name)
			}
		default:
			return fmt.Errorf("credential %q: unknown source %q (want env or file)", name, cred.Source)
		}
		declared[name] = true
	}
	if err := validateSandbox("sandbox", c.Sandbox, true, credentialEnv); err != nil {
		return err
	}

	seenTokenFiles := map[string]string{}
	for _, name := range c.ServerNames() {
		s := c.Servers[name]
		if !serverNameRe.MatchString(name) {
			return fmt.Errorf("server %q: invalid name (allowed: letters, digits, _ and -)", name)
		}
		if name == AuthorizationServerOutpost {
			return fmt.Errorf("server %q: name is reserved for Outpost built-ins", name)
		}
		if s == nil {
			return fmt.Errorf("server %q: empty definition", name)
		}
		if s.Timeout.Std() < 0 {
			return fmt.Errorf("server %q: timeout must not be negative", name)
		}
		if err := rejectCredentialRef("server "+name+" command", s.Command); err != nil {
			return err
		}
		if err := rejectCredentialRef("server "+name+" dir", s.Dir); err != nil {
			return err
		}
		if err := rejectCredentialRef("server "+name+" url", s.URL); err != nil {
			return err
		}
		for i, arg := range s.Args {
			if err := rejectCredentialRef(fmt.Sprintf("server %s args[%d]", name, i), arg); err != nil {
				return err
			}
		}
		for key := range s.Env {
			if err := rejectCredentialRef("server "+name+" env variable name", key); err != nil {
				return err
			}
		}
		for key := range s.Headers {
			if err := rejectCredentialRef("server "+name+" header name", key); err != nil {
				return err
			}
		}
		if err := validateRefs(fmt.Sprintf("server %s env", name), s.Env, declared); err != nil {
			return err
		}
		if err := validateRefs(fmt.Sprintf("server %s headers", name), s.Headers, declared); err != nil {
			return err
		}
		if err := validateAuth(name, s, declared); err != nil {
			return err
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
		if s.Sandbox != nil {
			if s.Transport != TransportStdio {
				return fmt.Errorf("server %q: sandbox is only valid for stdio servers", name)
			}
			if err := validateSandbox(fmt.Sprintf("server %q sandbox", name), *s.Sandbox, false, credentialEnv); err != nil {
				return err
			}
		}
		switch s.Restart {
		case "", RestartOnFailure, RestartAlways, RestartNever:
		default:
			return fmt.Errorf("server %q: invalid restart policy %q", name, s.Restart)
		}
		if s.Auth.Type == AuthTypeOAuth {
			path, err := OAuthTokenPath("", s.Auth, name)
			if err != nil {
				return fmt.Errorf("server %q: %w", name, err)
			}
			if s.Auth.TokenFile != "" {
				key := tokenPathKey(path)
				if previous, ok := seenTokenFiles[key]; ok {
					return fmt.Errorf("server %q: token_file is also used by server %q", name, previous)
				}
				seenTokenFiles[key] = name
			}
		}
	}
	if err := c.validateAuthorization(seenAgents); err != nil {
		return err
	}
	return nil
}

// validateSandbox checks a global or per-server sandbox policy. Global policies
// may set mode, network, inherited environment and limits; filesystem grants
// are intentionally server-scoped.
func validateSandbox(field string, s Sandbox, global bool, credentialEnv map[string]bool) error {
	switch s.Mode {
	case "", SandboxModeEnforce, SandboxModeOff:
	default:
		return fmt.Errorf("%s.mode must be %q or %q", field, SandboxModeEnforce, SandboxModeOff)
	}
	switch s.Network {
	case "", SandboxNetworkNone, SandboxNetworkHost:
	default:
		return fmt.Errorf("%s.network must be %q or %q", field, SandboxNetworkNone, SandboxNetworkHost)
	}
	if global && (len(s.Read) > 0 || len(s.Write) > 0) {
		return fmt.Errorf("%s.read and %s.write are only valid on individual stdio servers", field, field)
	}
	seenEnv := map[string]bool{}
	for i, name := range s.Env.Inherit {
		if !validEnvName(name) {
			return fmt.Errorf("%s.env.inherit[%d]: invalid environment variable name %q", field, i, name)
		}
		if seenEnv[name] {
			return fmt.Errorf("%s.env.inherit[%d]: duplicate variable %q", field, i, name)
		}
		if sandboxReservedEnv(name) {
			return fmt.Errorf("%s.env.inherit[%d]: %q is managed by the sandbox", field, i, name)
		}
		if credentialEnv[name] {
			return fmt.Errorf("%s.env.inherit[%d]: %q is a credential source and must be passed through server env instead", field, i, name)
		}
		seenEnv[name] = true
	}
	if err := validateSandboxPaths(field+".read", s.Read, false); err != nil {
		return err
	}
	if err := validateSandboxPaths(field+".write", s.Write, true); err != nil {
		return err
	}
	if err := validateSandboxLimits(field+".limits", s.Limits); err != nil {
		return err
	}
	return nil
}

func validateSandboxPaths(field string, paths []string, write bool) error {
	seen := map[string]bool{}
	for i, p := range paths {
		if p == "" {
			return fmt.Errorf("%s[%d]: path must not be empty", field, i)
		}
		if strings.TrimSpace(p) != p {
			return fmt.Errorf("%s[%d]: path must not have leading or trailing whitespace", field, i)
		}
		if strings.ContainsAny(p, "\x00\r\n") {
			return fmt.Errorf("%s[%d]: path contains an invalid character", field, i)
		}
		if strings.Contains(p, "${") {
			continue
		}
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s[%d]: path must be absolute", field, i)
		}
		if filepath.Clean(p) != p {
			return fmt.Errorf("%s[%d]: path must be clean (%q)", field, i, filepath.Clean(p))
		}
		if p == "/" {
			return fmt.Errorf("%s[%d]: the host root cannot be granted", field, i)
		}
		if err := rejectDynamicGrant(p, write); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
		if seen[p] {
			return fmt.Errorf("%s[%d]: duplicate path %q", field, i, p)
		}
		seen[p] = true
	}
	return nil
}

func rejectDynamicGrant(path string, write bool) error {
	for _, root := range []string{"/proc", "/sys", "/dev", "/run"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return fmt.Errorf("path %q is managed by the sandbox and cannot be granted", path)
		}
	}
	if !write {
		for _, root := range []string{"/etc", "/home", "/root", "/var", "/tmp", "/var/tmp"} {
			if path == root {
				return fmt.Errorf("refusing to grant the whole %s tree read-only", root)
			}
		}
		if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == path {
			return fmt.Errorf("refusing to grant the home directory itself read-only")
		}
		return nil
	}
	for _, root := range []string{"/boot", "/etc", "/home", "/root", "/usr", "/var", "/tmp", "/var/tmp"} {
		if path == root {
			return fmt.Errorf("refusing to grant the whole %s tree read-write", root)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == path {
		return fmt.Errorf("refusing to grant the home directory itself read-write")
	}
	return nil
}

func validateSandboxLimits(field string, l SandboxLimits) error {
	values := []struct {
		name  string
		value int64
		max   int64
	}{
		{"cpu_seconds", l.CPUSeconds, 1 << 32},
		{"file_size_mb", l.FileSizeMB, 1 << 30},
		{"open_files", l.OpenFiles, 1 << 24},
		{"memory_mb", l.MemoryMB, 1 << 30},
		{"processes", l.Processes, 1 << 20},
		{"tmpfs_mb", l.TmpfsMB, 1 << 20},
		{"shm_mb", l.ShmMB, 1 << 20},
	}
	for _, v := range values {
		if v.value < 0 {
			return fmt.Errorf("%s.%s must not be negative", field, v.name)
		}
		if v.value > v.max {
			return fmt.Errorf("%s.%s exceeds the maximum of %d", field, v.name, v.max)
		}
	}
	return nil
}

func sandboxReservedEnv(name string) bool {
	upper := strings.ToUpper(name)
	switch upper {
	case "PATH", "HOME", "PWD", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME",
		"SHELL", "OUTPOST_SANDBOX":
		return true
	}
	return strings.HasPrefix(upper, "XDG_") || strings.HasPrefix(upper, "OUTPOST_") ||
		strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_")
}

// validateAuthorization validates the per-principal policy against the
// configured agents and servers. Unknown server or agent names are rejected so
// a typo cannot silently widen access through the global default.
func (c *Config) validateAuthorization(agents map[string]bool) error {
	switch c.Authorization.Default {
	case AuthorizationAllow, AuthorizationDeny:
	default:
		return fmt.Errorf("authorization.default must be %q or %q", AuthorizationAllow, AuthorizationDeny)
	}

	serverNames := map[string]bool{AuthorizationServerOutpost: true}
	for name := range c.Servers {
		serverNames[name] = true
	}
	for _, name := range sortedKeys(c.Authorization.Roles) {
		role := c.Authorization.Roles[name]
		if !agentNameRe.MatchString(name) {
			return fmt.Errorf("authorization.roles[%q]: invalid role name", name)
		}
		if role == nil {
			return fmt.Errorf("authorization.roles[%q]: empty definition", name)
		}
		if err := validateAuthorizationRules("authorization.roles["+name+"]", role.Allow, role.Deny, serverNames); err != nil {
			return err
		}
	}
	for _, name := range sortedKeys(c.Authorization.Agents) {
		if !agents[name] {
			return fmt.Errorf("authorization.agents[%q]: unknown agent", name)
		}
		if err := validateAuthorizationPrincipal("authorization.agents["+name+"]", c.Authorization.Agents[name], c.Authorization.Roles, serverNames); err != nil {
			return err
		}
	}
	if c.Authorization.Stdio != nil {
		if err := validateAuthorizationPrincipal("authorization.stdio", c.Authorization.Stdio, c.Authorization.Roles, serverNames); err != nil {
			return err
		}
	}
	if c.Authorization.Anonymous != nil {
		if err := validateAuthorizationPrincipal("authorization.anonymous", c.Authorization.Anonymous, c.Authorization.Roles, serverNames); err != nil {
			return err
		}
	}
	return nil
}

func validateAuthorizationPrincipal(field string, p *AuthorizationPrincipal, roles map[string]*AuthorizationRole, servers map[string]bool) error {
	if p == nil {
		return fmt.Errorf("%s: empty definition", field)
	}
	switch p.Default {
	case "", AuthorizationAllow, AuthorizationDeny:
	default:
		return fmt.Errorf("%s.default must be %q or %q", field, AuthorizationAllow, AuthorizationDeny)
	}
	seen := map[string]bool{}
	for i, role := range p.Roles {
		if role == "" {
			return fmt.Errorf("%s.roles[%d]: role name must not be empty", field, i)
		}
		if _, ok := roles[role]; !ok {
			return fmt.Errorf("%s.roles[%d]: unknown role %q", field, i, role)
		}
		if seen[role] {
			return fmt.Errorf("%s.roles[%d]: duplicate role %q", field, i, role)
		}
		seen[role] = true
	}
	return validateAuthorizationRules(field, p.Allow, p.Deny, servers)
}

func validateAuthorizationRules(field string, allow, deny []AuthorizationRule, servers map[string]bool) error {
	for i, rule := range allow {
		if err := validateAuthorizationRule(fmt.Sprintf("%s.allow[%d]", field, i), rule, servers); err != nil {
			return err
		}
	}
	for i, rule := range deny {
		if err := validateAuthorizationRule(fmt.Sprintf("%s.deny[%d]", field, i), rule, servers); err != nil {
			return err
		}
	}
	return nil
}

func validateAuthorizationRule(field string, rule AuthorizationRule, servers map[string]bool) error {
	if rule.Server == "" {
		return fmt.Errorf("%s.server is required", field)
	}
	if strings.TrimSpace(rule.Server) != rule.Server {
		return fmt.Errorf("%s.server must not have leading or trailing whitespace", field)
	}
	if err := rejectCredentialRef(field+".server", rule.Server); err != nil {
		return err
	}
	if rule.Server != "*" && !servers[rule.Server] {
		return fmt.Errorf("%s.server: unknown server %q", field, rule.Server)
	}
	seenKinds := map[string]bool{}
	for i, kind := range rule.Kinds {
		switch kind {
		case AuthorizationKindTool, AuthorizationKindPrompt, AuthorizationKindResource, AuthorizationKindTemplate, AuthorizationKindServer:
		default:
			return fmt.Errorf("%s.kinds[%d]: unknown kind %q", field, i, kind)
		}
		if seenKinds[kind] {
			return fmt.Errorf("%s.kinds[%d]: duplicate kind %q", field, i, kind)
		}
		seenKinds[kind] = true
	}
	for i, name := range rule.Names {
		if name == "" {
			return fmt.Errorf("%s.names[%d] must not be empty", field, i)
		}
		if strings.TrimSpace(name) != name || strings.ContainsAny(name, "\x00\r\n\t") {
			return fmt.Errorf("%s.names[%d] contains invalid whitespace", field, i)
		}
		if err := rejectCredentialRef(fmt.Sprintf("%s.names[%d]", field, i), name); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// validateAuth validates the structured auth block for one server.
func validateAuth(name string, s *Server, declared map[string]bool) error {
	auth := s.Auth
	if u, err := url.Parse(s.URL); err == nil && u.User != nil {
		if auth.Type != "" {
			return fmt.Errorf("server %q: url userinfo cannot be combined with auth.type", name)
		}
		for key := range s.Headers {
			if strings.EqualFold(key, "Authorization") {
				return fmt.Errorf("server %q: url userinfo cannot be combined with an Authorization header", name)
			}
		}
	}
	switch auth.Type {
	case "":
		if auth.Token != "" || auth.ClientID != "" || auth.ClientSecret != "" ||
			len(auth.Scopes) > 0 || auth.RedirectURL != "" || auth.TokenFile != "" {
			return fmt.Errorf("server %q: auth type is required when auth fields are set", name)
		}
		return nil
	case AuthTypeBearer:
		if s.Transport != TransportHTTP {
			return fmt.Errorf("server %q: bearer auth requires the http transport", name)
		}
		if err := rejectCredentialRef("server "+name+" auth.client_id", auth.ClientID); err != nil {
			return err
		}
		if auth.ClientID != "" || auth.ClientSecret != "" || len(auth.Scopes) > 0 ||
			auth.RedirectURL != "" || auth.TokenFile != "" {
			return fmt.Errorf("server %q: bearer auth only supports auth.token", name)
		}
		ref, ok, err := credential.One(auth.Token)
		if err != nil {
			return fmt.Errorf("server %q: auth.token: %w", name, err)
		}
		if !ok {
			return fmt.Errorf("server %q: auth.token must be exactly one ${credential:name} reference", name)
		}
		if !declared[ref] {
			return fmt.Errorf("server %q: auth.token references unknown credential %q", name, ref)
		}
	case AuthTypeOAuth:
		if s.Transport != TransportHTTP {
			return fmt.Errorf("server %q: OAuth auth requires the http transport", name)
		}
		if auth.Token != "" {
			return fmt.Errorf("server %q: auth.token is only valid for bearer auth", name)
		}
		if err := rejectCredentialRef("server "+name+" auth.client_id", auth.ClientID); err != nil {
			return err
		}
		if err := rejectCredentialRef("server "+name+" auth.redirect_url", auth.RedirectURL); err != nil {
			return err
		}
		if err := rejectCredentialRef("server "+name+" auth.token_file", auth.TokenFile); err != nil {
			return err
		}
		if auth.ClientSecret != "" {
			if auth.ClientID == "" {
				return fmt.Errorf("server %q: auth.client_secret requires auth.client_id", name)
			}
			ref, ok, err := credential.One(auth.ClientSecret)
			if err != nil {
				return fmt.Errorf("server %q: auth.client_secret: %w", name, err)
			}
			if !ok {
				return fmt.Errorf("server %q: auth.client_secret must be exactly one ${credential:name} reference", name)
			}
			if !declared[ref] {
				return fmt.Errorf("server %q: auth.client_secret references unknown credential %q", name, ref)
			}
		}
		if err := ValidateLoopbackRedirectURL(auth.RedirectURL); err != nil {
			return fmt.Errorf("server %q: auth.redirect_url: %w", name, err)
		}
		seenScopes := map[string]bool{}
		for i, scope := range auth.Scopes {
			if err := rejectCredentialRef(fmt.Sprintf("server %s auth.scopes[%d]", name, i), scope); err != nil {
				return err
			}
			if scope == "" || strings.TrimSpace(scope) != scope || strings.ContainsAny(scope, " \t\r\n") {
				return fmt.Errorf("server %q: auth.scopes[%d] is not a valid scope token", name, i)
			}
			if seenScopes[scope] {
				return fmt.Errorf("server %q: duplicate auth scope %q", name, scope)
			}
			seenScopes[scope] = true
		}
		if strings.TrimSpace(auth.TokenFile) != auth.TokenFile {
			return fmt.Errorf("server %q: auth.token_file must not have leading or trailing whitespace", name)
		}
	default:
		return fmt.Errorf("server %q: unknown auth type %q (want bearer or oauth)", name, auth.Type)
	}

	if s.Transport == TransportHTTP {
		for key := range s.Headers {
			if strings.EqualFold(key, "Authorization") {
				return fmt.Errorf("server %q: headers must not set Authorization when auth.type is %q", name, auth.Type)
			}
		}
	}
	return nil
}

// validateRefs resolves every credential reference in a map and checks that it
// names a declared credential. Map iteration is sorted for deterministic errors.
func validateRefs(field string, values map[string]string, declared map[string]bool) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		refs, err := credential.Refs(values[key])
		if err != nil {
			return fmt.Errorf("%s[%s]: %w", field, key, err)
		}
		for _, ref := range refs {
			if !declared[ref] {
				return fmt.Errorf("%s[%s] references unknown credential %q", field, key, ref)
			}
		}
	}
	return nil
}

// rejectCredentialRef rejects credential references in fields where resolving a
// secret would change program behavior, routing, or security settings.
func rejectCredentialRef(field, value string) error {
	if credential.HasRef(value) {
		return fmt.Errorf("%s must not contain a credential reference", field)
	}
	return nil
}

// ValidateLoopbackRedirectURL validates an OAuth redirect URL. Values containing
// ${VAR} are accepted by Load and checked again after expansion. Only http URLs
// on a loopback host are allowed so the authorization code is never sent over a
// network or to a non-local listener.
func ValidateLoopbackRedirectURL(raw string) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("whitespace is not allowed")
	}
	if strings.Contains(raw, "${") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return fmt.Errorf("scheme must be http")
	}
	if u.User != nil {
		return fmt.Errorf("userinfo is not allowed")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("host is required")
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("host must be a loopback address")
		}
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("query and fragment are not allowed")
	}
	return nil
}

// OAuthTokenPath returns the token file path for a server. configPath is the
// path the config was loaded from; an empty value is only useful for checking
// relative file names. An explicit relative auth.token_file is resolved against
// the config file's directory.
func OAuthTokenPath(configPath string, auth Auth, server string) (string, error) {
	if auth.TokenFile != "" {
		path := auth.TokenFile
		if !filepath.IsAbs(path) {
			if configPath == "" {
				return filepath.Clean(path), nil
			}
			base, err := filepath.Abs(configPath)
			if err != nil {
				return "", fmt.Errorf("resolving config path: %w", err)
			}
			path = filepath.Join(filepath.Dir(base), path)
		}
		return filepath.Clean(path), nil
	}
	if configPath == "" {
		return filepath.Join(DefaultOAuthDir, server+".json"), nil
	}
	base, err := filepath.Abs(configPath)
	if err != nil {
		return "", fmt.Errorf("resolving config path: %w", err)
	}
	return filepath.Join(filepath.Dir(base), DefaultOAuthDir, server+".json"), nil
}

// tokenPathKey normalizes a token path for duplicate detection. Windows paths
// are case-insensitive even though filepath.Clean preserves their spelling.
func tokenPathKey(path string) string {
	key := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key
}

// ValidateOAuthTokenPaths checks that the expanded config does not route two
// OAuth servers to the same token file. configPath is required to resolve
// relative overrides and defaults.
func (c *Config) ValidateOAuthTokenPaths(configPath string) error {
	seen := map[string]string{}
	for _, name := range c.ServerNames() {
		s := c.Servers[name]
		if s == nil || s.Auth.Type != AuthTypeOAuth {
			continue
		}
		path, err := OAuthTokenPath(configPath, s.Auth, name)
		if err != nil {
			return fmt.Errorf("server %q: %w", name, err)
		}
		key := tokenPathKey(path)
		if previous, ok := seen[key]; ok {
			return fmt.Errorf("server %q: token file %s is also used by server %q", name, path, previous)
		}
		seen[key] = name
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

// credentialNames returns the configured credential names sorted.
func (c *Config) credentialNames() []string {
	names := make([]string, 0, len(c.Credentials))
	for name := range c.Credentials {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// CredentialNames returns the configured credential names sorted.
func (c *Config) CredentialNames() []string { return c.credentialNames() }

// Redacted returns a copy with agent token hashes, upstream secret values and
// secret-bearing auth fields masked, suitable for logging. The receiver is not
// modified.
func (c *Config) Redacted() *Config {
	clone := *c
	clone.Agents = make([]Agent, len(c.Agents))
	for i, a := range c.Agents {
		clone.Agents[i] = Agent{Name: a.Name, TokenHash: redact(a.TokenHash)}
	}
	clone.Credentials = make(map[string]*Credential, len(c.Credentials))
	for name, cred := range c.Credentials {
		if cred == nil {
			clone.Credentials[name] = nil
			continue
		}
		cp := *cred
		if cp.Path != "" {
			cp.Path = redactPath(cp.Path)
		}
		clone.Credentials[name] = &cp
	}
	servers := make(map[string]*Server, len(c.Servers))
	for name, s := range c.Servers {
		if s == nil {
			continue
		}
		cp := *s
		cp.URL = RedactURL(cp.URL)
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
		cp.Auth = s.Auth
		cp.Auth.Scopes = append([]string(nil), s.Auth.Scopes...)
		if cp.Auth.Token != "" {
			cp.Auth.Token = redact(cp.Auth.Token)
		}
		if cp.Auth.ClientSecret != "" {
			cp.Auth.ClientSecret = redact(cp.Auth.ClientSecret)
		}
		servers[name] = &cp
	}
	clone.Servers = servers
	return &clone
}

// RedactURL masks URL userinfo, which may contain a password. It deliberately
// leaves the rest of the URL intact for diagnostics.
func RedactURL(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("redacted")
	return u.String()
}

// redactPath keeps a credential file path identifiable while masking its final
// component, which is sometimes itself a secret name.
func redactPath(path string) string {
	dir, base := filepath.Split(path)
	if base == "" {
		return path
	}
	return filepath.Join(dir, "****")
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
