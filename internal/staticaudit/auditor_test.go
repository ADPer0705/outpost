package staticaudit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestAuditConfigFlagsToxicCombosAndSecrets(t *testing.T) {
	home, _ := os.UserHomeDir()
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:8080"},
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
					RWBinds: []string{filepath.Join(home, ".ssh")},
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
			},
		},
		Policies: map[string]config.PolicyProfile{
			"bad": {Default: "allow"},
		},
	}

	findings := AuditConfig(cfg)
	if !HasCritical(findings) {
		t.Fatalf("expected critical findings, got %+v", findings)
	}

	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code] = true
	}
	for _, want := range []string{"PLAINTEXT_SECRET", "TOXIC_EXEC_NETWORK_COMBO", "BROAD_RW_BIND", "DEFAULT_ALLOW_POLICY"} {
		if !codes[want] {
			t.Errorf("missing expected finding %s in %+v", want, findings)
		}
	}
}
