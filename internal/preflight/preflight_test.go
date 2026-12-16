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

// =============================================================================
// Config audit tests
// =============================================================================

func TestCheckConfigNilAndDeterministic(t *testing.T) {
	if got := CheckConfig(nil); got != nil {
		t.Fatalf("CheckConfig(nil) = %+v, want nil", got)
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"zeta": {Transport: "stdio", Command: "mcp-a"},
			"alfa": {Transport: "stdio", Command: "mcp-b"},
		},
	}
	first := CheckConfig(cfg)
	second := CheckConfig(cfg)
	if len(first) != 2 || len(second) != 2 {
		t.Fatalf("expected 2 findings, got %d / %d", len(first), len(second))
	}
	if first[0].Target != "upstreams.alfa" || first[1].Target != "upstreams.zeta" {
		t.Fatalf("unexpected non-deterministic order: %+v", first)
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("run mismatch at %d: %+v vs %+v", i, first[i], second[i])
		}
	}
}

func TestCheckConfigDefaultConfigAndExampleYAML(t *testing.T) {
	defCfg := config.DefaultConfig(
		"/tmp/outpost-cfg", "/tmp/outpost-data", "/tmp/outpost.sock",
	)
	if findings := CheckConfig(defCfg); len(findings) != 0 {
		t.Fatalf("DefaultConfig findings = %+v, want 0", findings)
	}

	exCfg, err := config.Load(
		filepath.Join("..", "config", "outpost.example.yaml"),
	)
	if err != nil {
		t.Fatalf("config.Load(outpost.example.yaml): %v", err)
	}
	if findings := CheckConfig(exCfg); len(findings) != 0 {
		t.Fatalf("outpost.example.yaml findings = %+v, want 0", findings)
	}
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
					RWBinds: []string{
						filepath.Join(home, ".ssh"),
						"/etc/shadow",
					},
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
			AuditSign: config.AuditSignConfig{Enabled: new(false)},
		},
	}

	findings := CheckConfig(cfg)
	if !HasCritical(findings) {
		t.Fatalf("expected critical findings, got %+v", findings)
	}

	codes := findingCodes(findings)
	for _, want := range []string{
		CodeNonLoopbackIngress,
		CodePlaintextSecret,
		CodeUnsandboxedStdio,
		CodeToxicExecNetworkCombo,
		CodeBroadRWBind,
		CodeDefaultAllowPolicy,
		CodeUnsignedAuditLog,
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
			t.Errorf("missing OAuth finding %s in %+v", wantTarget, findings)
		}
	}
	if targets["upstreams.hardened.oauth.client_secret"] ||
		targets["upstreams.hardened.oauth.subject_token"] {
		t.Errorf("unexpected OAuth finding for hardened upstream: %+v", findings)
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
		t.Fatalf("expected critical findings, got %+v", findings)
	}
	var count int
	for _, f := range findings {
		if f.Code == CodeInvalidUpstreamName && f.Severity == SeverityCritical {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 INVALID_UPSTREAM_NAME findings, got %d", count)
	}
}

func TestCheckConfigURLSecretsAndReservedRefs(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"url-leak": {
				Transport: "streamable_http",
				URL:       "https://user:rawpass@api.example.com/mcp?api_key=mysecret",
			},
			"url-vault": {
				Transport: "streamable_http",
				URL:       "https://user:secret://api_pw@api.example.com/mcp",
			},
			"reserved": {
				Transport: "streamable_http",
				URL:       "https://api.example.com/mcp",
				Env: map[string]string{
					"A": "secret://__outpost_master",
				},
				Headers: map[string]string{
					"Authorization": "Bearer secret://__outpost_tofu",
				},
				OAuth: &config.OAuthConfig{
					TokenURL:     "https://auth.example.com/token",
					ClientID:     "cid",
					ClientSecret: "secret://__outpost_hitl",
				},
			},
		},
	}

	findings := CheckConfig(cfg)
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.Target+"|"+f.Code]++
	}
	for _, key := range []string{
		"upstreams.url-leak.url|" + CodePlaintextSecret,
		"upstreams.url-leak.url.query.api_key|" + CodePlaintextSecret,
		"upstreams.reserved.env.A|" + CodeReservedSecretRef,
		"upstreams.reserved.headers.Authorization|" + CodeReservedSecretRef,
		"upstreams.reserved.oauth.client_secret|" + CodeReservedSecretRef,
	} {
		if counts[key] != 1 {
			t.Errorf("expected finding %q once, got %d in %+v", key, counts[key], findings)
		}
	}
	if counts["upstreams.url-vault.url|"+CodePlaintextSecret] != 0 {
		t.Errorf("unexpected URL userinfo leak on vault password: %+v", findings)
	}
}

func TestCheckConfigEdgeCasesAndIngress(t *testing.T) {
	// 127.0.0.2 is loopback (127.0.0.0/8) and stays clean.
	loopCfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.2:30000"},
	}
	if findings := CheckConfig(loopCfg); len(findings) != 0 {
		t.Fatalf("expected 127.0.0.2 to stay clean, got %+v", findings)
	}

	// Whitespace-only allowed_hosts still triggers NON_LOOPBACK_INGRESS.
	blankHosts := &config.Config{
		Server: config.ServerConfig{
			Listen:       "0.0.0.0:30000",
			AllowedHosts: []string{"  ", ""},
		},
	}
	if !findingCodes(CheckConfig(blankHosts))[CodeNonLoopbackIngress] {
		t.Fatalf("expected %s for whitespace allowed_hosts", CodeNonLoopbackIngress)
	}

	// Bare "secret://" and rw_binds: ["~"] both trigger CRITICAL findings.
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
	if !codes[CodePlaintextSecret] || !codes[CodeBroadRWBind] {
		t.Fatalf("expected PLAINTEXT_SECRET and BROAD_RW_BIND, got %v", codes)
	}
}

// =============================================================================
// Secret detection heuristic tests
// =============================================================================

func TestSecretHeuristicsFalsePositivesAndTruePositives(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"benign": {
				Transport: "stdio",
				Command:   "mcp-fs",
				Args:      []string{"-c", "config.yaml", "-e", "prod"},
				Env: map[string]string{
					"PATH":            "/usr/local/bin:/usr/bin",
					"GOPATH":          "/home/dev/go",
					"PYTHONPATH":      "/opt/mcp/lib",
					"KEYBOARD_LAYOUT": "us",
					"AUTHOR":          "outpost",
					"OAUTH_CLIENT_ID": "public-client-123",
					"MAX_TOKENS":      "4096",
					"AUTH_ENABLED":    "true",
					"TOKEN_TTL":       "3600",
					"KEY_TYPE":        "ed25519",
					"PASSWORD_FILE":   "/run/secrets/db_password",
					"TOKEN_HEADER":    "Authorization",
				},
				Sandbox: config.SandboxConfig{Enabled: true},
			},
		},
	}
	if findings := CheckConfig(cfg); len(findings) != 0 {
		t.Fatalf("expected 0 findings for benign metadata env/flags, got %+v", findings)
	}

	truePositives := []struct {
		key string
		val string
	}{
		{"GITHUB_PAT", "my-pat-value"},
		{"API_KEY", "my-api-key"},
		{"X-Api-Key", "my-header-key"},
		{"Authorization", "custom-scheme-abc"},
		{"BASIC_AUTH", "dXNlcjpwYXNz"},
		{"DB_PASSWORD", "123456"},
		{"AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"},
		{"OPAQUE_SETTING", "aB3$kL9!mN2@pQ5#rT8^vW1&xZ4*"},
		{"DIGEST_HEX", "0123456789abcdef0123456789abcdef0123456789abcdef"},
	}
	for _, tc := range truePositives {
		if !looksLikePlaintextSecret(tc.key, tc.val) {
			t.Errorf("looksLikePlaintextSecret(%q, %q) = false, want true", tc.key, tc.val)
		}
	}

	// Mixed valid secret:// plus trailing plaintext must still fail.
	mixed := checkSecretEntry("env.AUTH", "Authorization", "Bearer secret://ok extra_tok")
	if mixed == nil || mixed.Code != CodePlaintextSecret {
		t.Fatalf("expected PLAINTEXT_SECRET for mixed value, got %+v", mixed)
	}
}

// =============================================================================
// Command, domain & path helper tests
// =============================================================================

func TestCommandWrapperAndDomainHelpers(t *testing.T) {
	interpCases := []struct {
		cmd  string
		args []string
		want bool
	}{
		{"/usr/bin/env", []string{"FOO=bar", "python3.12", "-u"}, true},
		{"env", []string{"-S", "VAR=1 node20 --watch"}, true},
		{"timeout", []string{"-s", "TERM", "30s", "nice", "-n", "10", "bash"}, true},
		{"stdbuf", []string{"-o", "0", "nohup", "mcp-server", "--eval"}, true},
		{"mcp-server", []string{"-c", "cfg.yaml", "-e", "prod"}, false},
		{"timeout", []string{"-k", "5s", "10"}, false},
	}
	for _, tc := range interpCases {
		if got := isShellOrInterpreter(tc.cmd, tc.args); got != tc.want {
			t.Errorf("isShellOrInterpreter(%q, %v) = %v, want %v", tc.cmd, tc.args, got, tc.want)
		}
	}

	domainCases := []struct {
		domains []string
		want    bool
	}{
		{nil, false},
		{[]string{"*"}, false},
		{[]string{"*.*"}, false},
		{[]string{"**"}, false},
		{[]string{"0.0.0.0/0"}, false},
		{[]string{"::/0"}, false},
		{[]string{"api.github.com", "0.0.0.0"}, false},
		{[]string{"api.github.com", "registry.npmjs.org"}, true},
	}
	for _, tc := range domainCases {
		if got := hasRestrictiveAllowedDomains(tc.domains); got != tc.want {
			t.Errorf("hasRestrictiveAllowedDomains(%v) = %v, want %v", tc.domains, got, tc.want)
		}
	}
}

func TestProtectedPathsAndRootGuard(t *testing.T) {
	cfg := &config.Config{
		Secrets: config.SecretsConfig{
			MasterKeyPath: "/var/lib/outpost/master.key",
			VaultPath:     "/var/lib/outpost/secrets.enc",
		},
	}
	protected := configuredProtectedPaths(cfg)
	wantFallbackKey := "/var/lib/outpost/audit.key"
	var sawAuditKey bool
	for _, p := range protected {
		if p == wantFallbackKey {
			sawAuditKey = true
		}
	}
	if !sawAuditKey {
		t.Fatalf("expected fallback audit.key in %v", protected)
	}
	if !isPathOrSubpath("/var/lib/outpost/master.key", "/") {
		t.Fatal("isPathOrSubpath under root '/' = false, want true")
	}
	if isBroadOrSensitivePath("/tmp/work", "/home/alice", protected) {
		t.Fatal("/tmp/work flagged as broad or sensitive")
	}
	if !isBroadOrSensitivePath("/var/lib/outpost", "/home/alice", protected) {
		t.Fatal("parent dir of protected files should be flagged")
	}
}

// =============================================================================
// MCP JSON & risk acceptance tests
// =============================================================================

func TestCheckMCPJSONScansURLAndErrors(t *testing.T) {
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
      "url": "https://user:rawpw@mcp.example.com?token=secret://ok&token=ghp_repeated_bypass",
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
	if len(findings) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(findings), findings)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckMCPJSON(badPath); err == nil {
		t.Fatal("expected error for malformed mcp.json")
	}
	if _, err := CheckMCPJSON(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing mcp.json")
	}
}

func TestAcceptedRisksAndWaivability(t *testing.T) {
	if !HasCritical([]Finding{{Severity: SeverityCritical}}) {
		t.Fatal("HasCritical(unaccepted CRITICAL) = false, want true")
	}
	if HasCritical([]Finding{{Severity: SeverityCritical, Accepted: true}}) {
		t.Fatal("HasCritical(accepted CRITICAL) = true, want false")
	}

	for _, blocked := range []string{
		"", "  ", CodeInvalidUpstreamName, CodeReservedSecretRef, CodePlaintextSecret,
	} {
		if IsWaivable(blocked) {
			t.Errorf("IsWaivable(%q) = true, want false", blocked)
		}
	}
	for _, allowed := range []string{
		CodeUnsandboxedStdio, CodeToxicExecNetworkCombo, CodeBroadRWBind, CodeNonLoopbackIngress,
	} {
		if !IsWaivable(allowed) {
			t.Errorf("IsWaivable(%q) = false, want true", allowed)
		}
	}

	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:30000"},
		Upstreams: map[string]config.UpstreamConfig{
			"docker-mcp": {
				Transport: "stdio",
				Command:   "docker-mcp",
				Sandbox:   config.SandboxConfig{Enabled: false},
			},
			"bad__name": {
				Transport: "stdio",
				Command:   "mcp-fs",
				Env:       map[string]string{"API_KEY": "raw-secret"},
				Sandbox:   config.SandboxConfig{Enabled: true},
			},
		},
		Security: config.SecurityConfig{
			AcceptedRisks: []config.AcceptedRiskConfig{
				{
					Code:   CodeUnsandboxedStdio,
					Target: "upstreams.docker-mcp",
					Reason: "Host Docker socket reviewed locally",
				},
				{
					Code:   CodeUnsandboxedStdio,
					Target: "upstreams.*",
					Reason: "Wildcard target must be ignored",
				},
				{
					Code:   CodeUnsandboxedStdio,
					Target: "upstreams.docker-mcp",
					Reason: "",
				},
				{
					Code:   CodeInvalidUpstreamName,
					Target: "upstreams.bad__name",
					Reason: "Non-waivable invariant",
				},
				{
					Code:   CodePlaintextSecret,
					Target: "upstreams.bad__name.env.API_KEY",
					Reason: "Non-waivable secret",
				},
			},
		},
	}

	findings := CheckConfig(cfg)
	if !HasCritical(findings) {
		t.Fatalf("expected non-waivable findings to keep HasCritical true: %+v", findings)
	}
	for _, f := range findings {
		if f.Target == "upstreams.docker-mcp" && f.Code == CodeUnsandboxedStdio {
			if !f.Accepted || f.AcceptReason != "Host Docker socket reviewed locally" {
				t.Fatalf("expected accepted finding with reason, got %+v", f)
			}
			continue
		}
		if f.Accepted {
			t.Fatalf("non-waivable or unmatched finding unexpectedly accepted: %+v", f)
		}
	}

	// Only docker-mcp waived without bad__name -> HasCritical becomes false.
	delete(cfg.Upstreams, "bad__name")
	waivedOnly := CheckConfig(cfg)
	if len(waivedOnly) != 1 || !waivedOnly[0].Accepted {
		t.Fatalf("expected 1 accepted finding, got %+v", waivedOnly)
	}
	if HasCritical(waivedOnly) {
		t.Fatalf("expected HasCritical false when all CRITICAL findings accepted: %+v", waivedOnly)
	}
}
