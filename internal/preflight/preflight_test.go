package preflight

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func findingCodes(findings []Finding) map[string]bool {
	codes := make(map[string]bool, len(findings))
	for _, f := range findings {
		codes[f.Code] = true
	}
	return codes
}

func TestCheckConfigFlagsToxicCombosAndSecrets(t *testing.T) {
	home, _ := os.UserHomeDir()
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "0.0.0.0:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"unsafe-sh": {
				Transport: "stdio",
				Command:   "bash",
				Args:      []string{"-c", "echo hi"},
				Env: map[string]string{
					"GITHUB_TOKEN": "ghp_plaintext_secret_leak_123456",
				},
				Sandbox: config.SandboxConfig{
					Enabled: true,
					Network: true,
					RWBinds: []string{filepath.Join(home, ".ssh"), "/etc/shadow"},
				},
			},
			"unsandboxed": {
				Transport: "stdio",
				Command:   "mcp-fs",
				Sandbox: config.SandboxConfig{
					Enabled: false,
					RWBinds: []string{"/"},
				},
			},
			"oauth-plain": {
				Transport: "streamable_http",
				URL:       "https://api.example.com/mcp",
				OAuth: &config.OAuthConfig{
					TokenURL:     "https://auth.example.com/token",
					ClientID:     "cid",
					ClientSecret: "raw-oauth-secret",
					SubjectToken: "raw-subject-token",
				},
			},
			"hardened": {
				Transport: "stdio",
				Command:   "mcp-fs",
				Env:       map[string]string{"TOKEN": "secret://fs_tok"},
				Sandbox: config.SandboxConfig{
					Enabled: true,
					ROBinds: []string{"/usr"},
					RWBinds: []string{"/tmp/workspace"},
					Network: false,
				},
				OAuth: &config.OAuthConfig{
					TokenURL:     "https://auth.example.com/token",
					ClientID:     "cid",
					ClientSecret: "secret://oauth_cs",
					SubjectToken: "secret://oauth_st",
				},
			},
		},
		Policies: map[string]config.PolicyProfile{
			"bad": {Default: "allow"},
		},
		Security: config.SecurityConfig{
			AuditSign: config.AuditSignConfig{
				Enabled: new(false),
			},
		},
	}

	findings := CheckConfig(cfg)
	if !HasCritical(findings) {
		t.Fatalf("expected critical findings, got %+v", findings)
	}

	codes := findingCodes(findings)
	for _, want := range []string{
		"NON_LOOPBACK_INGRESS",
		"PLAINTEXT_SECRET",
		"UNSANDBOXED_STDIO",
		"TOXIC_EXEC_NETWORK_COMBO",
		"BROAD_RW_BIND",
		"DEFAULT_ALLOW_POLICY",
		"UNSIGNED_AUDIT_LOG",
	} {
		if !codes[want] {
			t.Errorf("missing expected finding %s in %+v", want, findings)
		}
	}

	targets := make(map[string]bool, len(findings))
	for _, f := range findings {
		targets[f.Target] = true
	}
	for _, wantTarget := range []string{
		"upstreams.oauth-plain.oauth.client_secret",
		"upstreams.oauth-plain.oauth.subject_token",
	} {
		if !targets[wantTarget] {
			t.Errorf("missing OAuth finding target %s in %+v", wantTarget, findings)
		}
	}
	if targets["upstreams.hardened.oauth.client_secret"] || targets["upstreams.hardened.oauth.subject_token"] {
		t.Errorf("unexpected OAuth finding for vault-backed hardened upstream: %+v", findings)
	}
}

func TestCheckConfigBenignEnvKeysAndSecretHints(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"benign": {
				Transport: "stdio",
				Command:   "mcp-fs",
				Env: map[string]string{
					"PATH":            "/usr/local/bin:/usr/bin",
					"GOPATH":          "/home/dev/go",
					"PYTHONPATH":      "/opt/mcp/lib",
					"KEYBOARD_LAYOUT": "us",
					"AUTHOR":          "outpost",
					"OAUTH_CLIENT_ID": "public-client-123",
				},
				Sandbox: config.SandboxConfig{Enabled: true},
			},
		},
	}
	if findings := CheckConfig(cfg); len(findings) != 0 {
		t.Fatalf("expected no findings for benign env keys, got %+v", findings)
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"GITHUB_PAT", "my-pat-value"},
		{"API_KEY", "my-api-key"},
		{"X-Api-Key", "my-header-key"},
		{"Authorization", "custom-scheme-abc"},
		{"BASIC_AUTH", "dXNlcjpwYXNz"},
	} {
		if !looksLikePlaintextSecret(tc.key, tc.val) {
			t.Errorf("expected looksLikePlaintextSecret(%q, %q) = true", tc.key, tc.val)
		}
	}
}

func TestCheckMCPJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	content := `{
  "mcpServers": {
    "local-stdio": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem"],
      "env": {
        "API_KEY": "plaintext-key",
        "SAFE_TOKEN": "secret://vault_tok",
        "PATH": "/usr/bin"
      }
    },
    "remote-http": {
      "url": "https://mcp.example.com",
      "headers": {
        "Authorization": "Bearer secret://http_tok"
      }
    }
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := CheckMCPJSON(path)
	if err != nil {
		t.Fatalf("CheckMCPJSON: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
	codes := findingCodes(findings)
	if !codes["PLAINTEXT_SECRET"] || !codes["UNPROXIED_MCP_STDIO"] {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestHasCritical(t *testing.T) {
	if HasCritical(nil) {
		t.Fatal("HasCritical(nil) = true, want false")
	}
	if HasCritical([]Finding{{Severity: SeverityHigh}, {Severity: SeverityWarn}}) {
		t.Fatal("HasCritical(HIGH/WARN) = true, want false")
	}
	if !HasCritical([]Finding{{Severity: SeverityWarn}, {Severity: SeverityCritical}}) {
		t.Fatal("HasCritical(WARN/CRITICAL) = false, want true")
	}
}

func TestCheckConfigDefaultConfigClean(t *testing.T) {
	cfg := config.DefaultConfig("/tmp/outpost-cfg", "/tmp/outpost-data", "/tmp/outpost.sock")
	if findings := CheckConfig(cfg); len(findings) != 0 {
		t.Fatalf("expected DefaultConfig to have 0 findings, got %+v", findings)
	}
}

func TestCheckConfigEdgeCases(t *testing.T) {
	// 127.0.0.2 is a loopback IP (127.0.0.0/8) and must not emit NON_LOOPBACK_INGRESS.
	loopCfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.2:30000"},
	}
	if findings := CheckConfig(loopCfg); len(findings) != 0 {
		t.Fatalf("expected 127.0.0.2 to be treated as loopback, got %+v", findings)
	}

	// Bare "secret://" without a secret name and rw_binds: ["~"] must be flagged.
	edgeCfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"edge": {
				Transport: "stdio",
				Command:   "mcp-fs",
				Env:       map[string]string{"API_KEY": "secret://"},
				Sandbox: config.SandboxConfig{
					Enabled: true,
					RWBinds: []string{"~"},
				},
			},
		},
	}
	codes := findingCodes(CheckConfig(edgeCfg))
	if !codes["PLAINTEXT_SECRET"] || !codes["BROAD_RW_BIND"] {
		t.Fatalf("expected PLAINTEXT_SECRET and BROAD_RW_BIND, got %v", codes)
	}
}

func TestCheckConfigExampleYAML(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "config", "outpost.example.yaml"))
	if err != nil {
		t.Fatalf("config.Load(outpost.example.yaml): %v", err)
	}
	if findings := CheckConfig(cfg); len(findings) != 0 {
		t.Fatalf("expected outpost.example.yaml to pass preflight with 0 findings, got %+v", findings)
	}
}

func TestCheckConfigInvalidUpstreamNames(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"a__b": {Transport: "streamable_http", URL: "https://example.com/mcp"},
			"":     {Transport: "streamable_http", URL: "https://example.com/mcp"},
		},
	}
	findings := CheckConfig(cfg)
	if !HasCritical(findings) {
		t.Fatalf("expected critical findings for invalid upstream names, got %+v", findings)
	}
	var count int
	for _, f := range findings {
		if f.Code == "INVALID_UPSTREAM_NAME" && f.Severity == SeverityCritical {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 CRITICAL INVALID_UPSTREAM_NAME findings, got %d in %+v", count, findings)
	}
}
