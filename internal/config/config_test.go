package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/ADPer0705/outpost/internal/security/models"
)

func testHash(t *testing.T, token string) string {
	t.Helper()
	hash, err := credential.HashToken(token)
	if err != nil {
		t.Fatalf("hashing token: %v", err)
	}
	return hash
}

func TestLoadDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg, err := Load(path, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.HTTP != "127.0.0.1:8090" {
		t.Errorf("default listen = %q", cfg.Listen.HTTP)
	}
	if cfg.Listen.Path != "/mcp" {
		t.Errorf("default path = %q", cfg.Listen.Path)
	}
	if cfg.NamespaceSeparator != "__" {
		t.Errorf("default separator = %q", cfg.NamespaceSeparator)
	}
	if !cfg.Metrics.Enabled {
		t.Errorf("metrics should default to enabled")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := Default()
	cfg.Servers["echo"] = &Server{
		Enabled:   true,
		Transport: TransportStdio,
		Command:   "/bin/echo",
		Args:      []string{"hi"},
		Env:       map[string]string{"TOKEN": "secret"},
	}
	token := "raw-token!"
	hash := testHash(t, token)
	cfg.Agents = []Agent{{Name: "cli", TokenHash: hash}}
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), token) {
		t.Fatal("config contains the raw agent token")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config permissions = %o, want 600", info.Mode().Perm())
	}

	loaded, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := loaded.Servers["echo"]; got == nil || got.Command != "/bin/echo" {
		t.Fatalf("server not round-tripped: %+v", got)
	}
	if loaded.Servers["echo"].Restart != RestartOnFailure {
		t.Errorf("restart default not applied: %q", loaded.Servers["echo"].Restart)
	}
	if loaded.Agents[0].TokenHash != hash {
		t.Errorf("agent token hash = %q", loaded.Agents[0].TokenHash)
	}
}

func TestEnvExpansion(t *testing.T) {
	t.Setenv("OUTPOST_TEST_SECRET", "s3cr3t")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
servers:
  echo:
    transport: stdio
    command: /bin/echo
    env:
      API_KEY: ${OUTPOST_TEST_SECRET}
    headers:
      X-Literal: $NOT_EXPANDED
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Servers["echo"].Env["API_KEY"]; got != "${OUTPOST_TEST_SECRET}" {
		t.Errorf("Load expanded a reference: %q", got)
	}
	expanded := cfg.Expanded()
	if got := expanded.Servers["echo"].Env["API_KEY"]; got != "s3cr3t" {
		t.Errorf("Expanded env = %q", got)
	}
	if got := expanded.Servers["echo"].Headers["X-Literal"]; got != "$NOT_EXPANDED" {
		t.Errorf("bare dollar was expanded: %q", got)
	}
	if got := cfg.Servers["echo"].Env["API_KEY"]; got != "${OUTPOST_TEST_SECRET}" {
		t.Errorf("Expanded mutated the original: %q", got)
	}

	// A CLI-style save must preserve the reference, not write the secret.
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "s3cr3t") {
		t.Fatal("saved config contains the expanded secret")
	}
	if !strings.Contains(string(data), "${OUTPOST_TEST_SECRET}") {
		t.Fatal("saved config lost the environment reference")
	}
}

func TestLoadRejectsPlaintextAgentToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
agents:
  - name: cli
    token: abc123
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil {
		t.Fatal("expected plaintext agent tokens to be rejected")
	}
}

func TestLoadRejectsRemovedProtocolField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("protocols: [\"2026-07-28\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil {
		t.Fatal("expected an error for the removed protocols field")
	}
}

func TestLoadEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.Path != "/mcp" {
		t.Errorf("default path = %q", cfg.Listen.Path)
	}
}

func TestValidateNamespaceSeparator(t *testing.T) {
	cfg := Default()
	cfg.NamespaceSeparator = "::"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for a separator outside the tool-name character set")
	}
	cfg.NamespaceSeparator = "__"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid separator rejected: %v", err)
	}
}

func TestValidateServerTransport(t *testing.T) {
	cfg := Default()
	cfg.Servers["bad"] = &Server{Transport: TransportStdio}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for stdio without command")
	}
	cfg.Servers["bad"] = &Server{Transport: TransportHTTP}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for http without url")
	}
	cfg.Servers["bad"] = &Server{Transport: TransportHTTP, URL: "localhost:3000/mcp"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for relative http url")
	}
	cfg.Servers["bad"] = &Server{Transport: "carrier-pigeon"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for unknown transport")
	}
	cfg.Servers["bad"] = &Server{Transport: TransportHTTP, URL: "https://example.com/mcp", Restart: "sometimes"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid HTTP restart policy")
	}
}

func TestValidateHTTPURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{name: "http", raw: "http://127.0.0.1:8090/mcp"},
		{name: "https", raw: "https://example.com/mcp"},
		{name: "query", raw: "https://example.com/mcp?tenant=home"},
		{name: "ipv6", raw: "http://[::1]:8090/mcp"},
		{name: "uppercase scheme", raw: "HTTPS://Example.COM/mcp"},
		{name: "environment reference", raw: "${MCP_URL}"},
		{name: "relative", raw: "localhost:3000/mcp", wantErr: true},
		{name: "unsupported scheme", raw: "ftp://example.com/mcp", wantErr: true},
		{name: "missing host", raw: "http://", wantErr: true},
		{name: "empty", raw: "", wantErr: true},
		{name: "garbage", raw: "not-a-url", wantErr: true},
		{name: "whitespace", raw: " https://example.com/mcp", wantErr: true},
		{name: "malformed port", raw: "http://example.com:bad/mcp", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateHTTPURL(tt.raw)
			if tt.wantErr && err == nil {
				t.Fatalf("ValidateHTTPURL(%q) = nil, want error", tt.raw)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateHTTPURL(%q) = %v, want nil", tt.raw, err)
			}
		})
	}
}

func TestValidateHTTPURLAfterExpansion(t *testing.T) {
	cfg := Default()
	cfg.Servers["remote"] = &Server{Transport: TransportHTTP, URL: "${MCP_URL}"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpanded reference rejected: %v", err)
	}

	t.Setenv("MCP_URL", "not-a-url")
	if err := cfg.Expanded().Validate(); err == nil {
		t.Fatal("expanded invalid url was accepted")
	}

	t.Setenv("MCP_URL", "https://example.com/mcp")
	if err := cfg.Expanded().Validate(); err != nil {
		t.Fatalf("expanded valid url rejected: %v", err)
	}
}

func TestHTTPRestartDefault(t *testing.T) {
	cfg := Default()
	cfg.Servers["remote"] = &Server{Transport: TransportHTTP, URL: "https://example.com/mcp"}
	cfg.applyDefaults()
	if got := cfg.Servers["remote"].Restart; got != RestartOnFailure {
		t.Fatalf("HTTP restart default = %q, want %q", got, RestartOnFailure)
	}
}

func TestValidateAgentName(t *testing.T) {
	hash := testHash(t, "test-token")
	cfg := Default()
	cfg.Agents = []Agent{{Name: "bad name", TokenHash: hash}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid agent name")
	}
	cfg.Agents = []Agent{{Name: strings.Repeat("a", credential.MaxAgentNameLength+1), TokenHash: hash}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for overlong agent name")
	}
	cfg.Agents = []Agent{{Name: "ok", TokenHash: ""}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for empty token hash")
	}
	cfg.Agents = []Agent{{Name: "ok", TokenHash: "not-a-hash"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for malformed token hash")
	}
}

func TestRedacted(t *testing.T) {
	hash := testHash(t, "supersecret")
	cfg := Default()
	cfg.Agents = []Agent{{Name: "cli", TokenHash: hash}}
	cfg.Servers["echo"] = &Server{
		Transport: TransportStdio,
		Command:   "/bin/echo",
		Env:       map[string]string{"API_KEY": "topsecretvalue"},
	}
	r := cfg.Redacted()
	if r.Agents[0].TokenHash == hash {
		t.Error("token hash not redacted")
	}
	if r.Servers["echo"].Env["API_KEY"] == "topsecretvalue" {
		t.Error("env not redacted")
	}
	// Original must be untouched.
	if cfg.Agents[0].TokenHash != hash {
		t.Error("redaction mutated the original")
	}
}

func TestLoadRejectsMultipleDocuments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "namespace_separator: \"__\"\n---\nnamespace_separator: \"--\"\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("Load error = %v", err)
	}
}

func TestLoadRejectsInvalidHTTPURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
servers:
  remote:
    transport: http
    url: localhost:3000/mcp
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "http or https") {
		t.Fatalf("Load error = %v, want invalid URL scheme", err)
	}
}

func TestLoadRejectsNegativeTimeout(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
servers:
  echo:
    transport: stdio
    command: /bin/echo
    timeout: -1s
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("Load error = %v", err)
	}
}

func TestDurationOverflow(t *testing.T) {
	if _, err := durationFromSeconds(float64(1 << 60)); err == nil {
		t.Fatal("expected an out-of-range duration error")
	}
}

func TestExpandEnvOnlyBracedReferences(t *testing.T) {
	t.Setenv("OUTPOST_EXPAND_A", "value-a")
	cases := map[string]string{
		"${OUTPOST_EXPAND_A}":       "value-a",
		"${OUTPOST_EXPAND_MISSING}": "",
		"$OUTPOST_EXPAND_A":         "$OUTPOST_EXPAND_A",
		"${1BAD}":                   "${1BAD}",
		"${OUTPOST_EXPAND_A":        "${OUTPOST_EXPAND_A",
		"literal":                   "literal",
	}
	for input, want := range cases {
		if got := expandEnv(input); got != want {
			t.Errorf("expandEnv(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAuditPathExpandsEnvironment(t *testing.T) {
	t.Setenv("OUTPOST_AUDIT_DIR", t.TempDir())
	cfg := Default()
	cfg.Logging.AuditFile = "${OUTPOST_AUDIT_DIR}/audit.jsonl"
	got, err := cfg.AuditPath("ignored.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "${") || !strings.HasSuffix(got, "audit.jsonl") {
		t.Fatalf("AuditPath = %q", got)
	}
}

func TestSecurityDefaults(t *testing.T) {
	cfg := Default()
	pi := cfg.Security.PromptInjection
	if pi.Model != models.DefaultModel {
		t.Errorf("model = %q, want %q", pi.Model, models.DefaultModel)
	}
	if pi.Variant != models.DefaultVariant {
		t.Errorf("variant = %q, want %q", pi.Variant, models.DefaultVariant)
	}
	if pi.ModelDir != "" {
		t.Errorf("model dir = %q, want empty", pi.ModelDir)
	}
	if pi.Timeout.Std() != 15*time.Second || pi.ProbeTimeout.Std() != 5*time.Second {
		t.Errorf("prompt-injection timeouts = %+v", pi)
	}
	if cfg.Security.OCR.Enabled {
		t.Error("OCR should be disabled by default")
	}
	if cfg.Security.OCR.Command != "tesseract" || cfg.Security.OCR.Languages != "eng" {
		t.Errorf("OCR defaults = %+v", cfg.Security.OCR)
	}
	if cfg.Security.CapabilityIntegrity.Mode != CapabilityModeEnforce {
		t.Errorf("capability mode = %q, want %q", cfg.Security.CapabilityIntegrity.Mode, CapabilityModeEnforce)
	}
	if cfg.Security.CapabilityIntegrity.InitialTrust != CapabilityInitialTOFU {
		t.Errorf("capability initial trust = %q, want %q", cfg.Security.CapabilityIntegrity.InitialTrust, CapabilityInitialTOFU)
	}
}

func TestCapabilityIntegrityDefaultsAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "security:\n  capability_integrity: {}\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Security.CapabilityIntegrity.Mode != CapabilityModeEnforce ||
		cfg.Security.CapabilityIntegrity.InitialTrust != CapabilityInitialTOFU {
		t.Fatalf("capability defaults = %+v", cfg.Security.CapabilityIntegrity)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"unknown mode", func(c *Config) { c.Security.CapabilityIntegrity.Mode = "off" }, "capability_integrity.mode"},
		{"unknown trust", func(c *Config) { c.Security.CapabilityIntegrity.InitialTrust = "always" }, "capability_integrity.initial_trust"},
		{"credential ref mode", func(c *Config) { c.Security.CapabilityIntegrity.Mode = "${credential:x}" }, "credential"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %v, want %q", err, tc.want)
			}
		})
	}
	cfg = Default()
	cfg.Security.CapabilityIntegrity.Mode = CapabilityModeObserve
	cfg.Security.CapabilityIntegrity.InitialTrust = CapabilityInitialManual
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid capability settings rejected: %v", err)
	}
}

func TestLoadRejectsPromptInjectionEnableSwitch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "security:\n  prompt_injection:\n    enabled: false\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "enabled") {
		t.Fatalf("Load error = %v, want unknown enabled field", err)
	}
}

func TestSecurityValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"unknown model", func(c *Config) { c.Security.PromptInjection.Model = "no-such-model" }, "model"},
		{"unknown variant", func(c *Config) { c.Security.PromptInjection.Variant = "no-such-variant" }, "variant"},
		{"zero timeout", func(c *Config) { c.Security.PromptInjection.Timeout = 0 }, "timeout"},
		{"negative probe timeout", func(c *Config) { c.Security.PromptInjection.ProbeTimeout = -1 }, "probe_timeout"},
		{"negative OCR timeout", func(c *Config) { c.Security.OCR.Enabled = true; c.Security.OCR.Timeout = -1 }, "ocr.timeout"},
		{"blank OCR command", func(c *Config) { c.Security.OCR.Enabled = true; c.Security.OCR.Command = " \t" }, "ocr.command"},
		{"blank OCR languages", func(c *Config) { c.Security.OCR.Enabled = true; c.Security.OCR.Languages = " " }, "ocr.languages"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %v, want %q", err, tc.want)
			}
		})
	}
	cfg := Default()
	cfg.Security.OCR.Enabled = false
	cfg.Security.OCR.Command = "definitely-not-installed"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled OCR command was validated: %v", err)
	}
}

func TestSecurityEnvExpansion(t *testing.T) {
	t.Setenv("OUTPOST_TEST_MODELS", "/srv/outpost-models")
	cfg := Default()
	cfg.Security.PromptInjection.ModelDir = "${OUTPOST_TEST_MODELS}/pi-guard"
	expanded := cfg.Expanded()
	if expanded.Security.PromptInjection.ModelDir != "/srv/outpost-models/pi-guard" {
		t.Fatalf("expanded model dir = %q", expanded.Security.PromptInjection.ModelDir)
	}
	if cfg.Security.PromptInjection.ModelDir != "${OUTPOST_TEST_MODELS}/pi-guard" {
		t.Fatalf("original model dir was mutated: %q", cfg.Security.PromptInjection.ModelDir)
	}
}

func authorizationTestConfig(t *testing.T) *Config {
	t.Helper()
	cfg := Default()
	cfg.Agents = []Agent{{Name: "alice", TokenHash: testHash(t, "alice-token")}}
	cfg.Servers["echo"] = &Server{
		Enabled:   true,
		Transport: TransportStdio,
		Command:   "/bin/echo",
	}
	return cfg
}

func TestAuthorizationDefaultsToDeny(t *testing.T) {
	cfg := Default()
	if cfg.Authorization.Default != AuthorizationDeny {
		t.Fatalf("default authorization = %q, want deny", cfg.Authorization.Default)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config rejected: %v", err)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  stdio: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Authorization.Default != AuthorizationDeny {
		t.Fatalf("omitted authorization loaded as %q, want deny", loaded.Authorization.Default)
	}
}

func TestAuthorizationValidation(t *testing.T) {
	valid := func() *Config {
		cfg := authorizationTestConfig(t)
		cfg.Authorization = Authorization{
			Default: AuthorizationDeny,
			Roles: map[string]*AuthorizationRole{
				"reader": {
					Allow: []AuthorizationRule{{
						Server: "echo",
						Kinds:  []string{AuthorizationKindTool},
						Names:  []string{"echo__*"},
					}},
					Deny: []AuthorizationRule{{
						Server: "echo",
						Kinds:  []string{AuthorizationKindTool},
						Names:  []string{"echo__secret"},
					}},
				},
			},
			Agents: map[string]*AuthorizationPrincipal{
				"alice": {Roles: []string{"reader"}},
			},
			Stdio: &AuthorizationPrincipal{Allow: []AuthorizationRule{{Server: "*"}}},
			Anonymous: &AuthorizationPrincipal{
				Default: AuthorizationAllow,
			},
		}
		return cfg
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("valid authorization rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"bad default", func(c *Config) { c.Authorization.Default = "maybe" }, "authorization.default"},
		{"unknown agent", func(c *Config) { c.Authorization.Agents["bob"] = &AuthorizationPrincipal{} }, "unknown agent"},
		{"unknown role", func(c *Config) { c.Authorization.Agents["alice"].Roles = []string{"missing"} }, "unknown role"},
		{"duplicate role", func(c *Config) { c.Authorization.Agents["alice"].Roles = []string{"reader", "reader"} }, "duplicate role"},
		{"unknown server", func(c *Config) { c.Authorization.Stdio.Allow[0].Server = "missing" }, "unknown server"},
		{"missing server", func(c *Config) { c.Authorization.Stdio.Allow[0].Server = "" }, "server is required"},
		{"bad kind", func(c *Config) { c.Authorization.Stdio.Allow[0].Kinds = []string{"blob"} }, "unknown kind"},
		{"credential ref", func(c *Config) { c.Authorization.Stdio.Allow[0].Names = []string{"${credential:x}"} }, "credential reference"},
		{"empty agent definition", func(c *Config) { c.Authorization.Agents["alice"] = nil }, "empty definition"},
		{"reserved upstream name", func(c *Config) {
			c.Servers[AuthorizationServerOutpost] = &Server{Enabled: true, Transport: TransportStdio, Command: "/bin/echo"}
		}, "reserved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAuthorizationStrictFieldsAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
agents:
  - name: alice
    token_hash: ` + testHash(t, "alice-token") + `
authorization:
  default: deny
  agents:
    alice:
      allow:
        - server: "*"
          kinds: [tool]
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path, true)
	if err != nil {
		t.Fatalf("reloading saved config: %v", err)
	}
	if loaded.Authorization.Default != AuthorizationDeny ||
		loaded.Authorization.Agents["alice"] == nil ||
		len(loaded.Authorization.Agents["alice"].Allow) != 1 {
		t.Fatalf("authorization did not round-trip: %+v", loaded.Authorization)
	}

	bad := strings.Replace(content, "kinds: [tool]", "kinds: [tool]\n          surprise: true", 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "field surprise not found") {
		t.Fatalf("unknown authorization field error = %v", err)
	}
}
