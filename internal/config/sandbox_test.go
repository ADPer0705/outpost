package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultSandboxPolicy(t *testing.T) {
	cfg := Default()
	if cfg.Sandbox.Mode != SandboxModeEnforce || cfg.Sandbox.Network != SandboxNetworkNone {
		t.Fatalf("default sandbox = %+v", cfg.Sandbox)
	}
	if cfg.Sandbox.Limits.TmpfsMB != DefaultSandboxTmpfsMB || cfg.Sandbox.Limits.ShmMB != DefaultSandboxShmMB {
		t.Fatalf("default tmpfs limits = %+v", cfg.Sandbox.Limits)
	}
}

func TestLoadSandboxAndExpandPaths(t *testing.T) {
	dir := t.TempDir()
	grant := filepath.Join(dir, "grant")
	t.Setenv("OUTPOST_TEST_GRANT", grant)
	path := filepath.Join(dir, "config.yaml")
	doc := `sandbox:
  mode: enforce
  network: none
  env:
    inherit: [LANG]
  limits:
    open_files: 2048
servers:
  local:
    enabled: true
    transport: stdio
    command: /bin/echo
    sandbox:
      network: host
      read: ["${OUTPOST_TEST_GRANT}"]
      write: []
      limits:
        memory_mb: 256
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	srv := cfg.Servers["local"]
	if srv.Sandbox == nil {
		t.Fatal("sandbox override was not loaded")
	}
	if srv.Sandbox.Read[0] != "${OUTPOST_TEST_GRANT}" {
		t.Fatalf("unexpanded read = %q", srv.Sandbox.Read[0])
	}
	if srv.Sandbox.Limits.OpenFiles != 0 {
		t.Fatalf("server open files = %d, want inheritance from the global default", srv.Sandbox.Limits.OpenFiles)
	}
	if cfg.Sandbox.Limits.OpenFiles != 2048 {
		t.Fatalf("global open files = %d", cfg.Sandbox.Limits.OpenFiles)
	}
	expanded := cfg.Expanded()
	if got := expanded.Servers["local"].Sandbox.Read[0]; got != grant {
		t.Fatalf("expanded read = %q, want %q", got, grant)
	}
	if got := cfg.Servers["local"].Sandbox.Read[0]; got != "${OUTPOST_TEST_GRANT}" {
		t.Fatalf("Expanded mutated the source config: %q", got)
	}
	if expanded.Sandbox.Mode != SandboxModeEnforce || expanded.Sandbox.Network != SandboxNetworkNone {
		t.Fatalf("expanded global sandbox = %+v", expanded.Sandbox)
	}
}

func TestValidateSandboxRejectsInvalidPolicies(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			name: "mode",
			doc: `sandbox:
  mode: maybe
servers: {}
`,
			want: "sandbox.mode",
		},
		{
			name: "network",
			doc: `sandbox:
  network: bridge
servers: {}
`,
			want: "sandbox.network",
		},
		{
			name: "global grant",
			doc: `sandbox:
  read: [/tmp]
servers: {}
`,
			want: "only valid on individual stdio servers",
		},
		{
			name: "reserved env",
			doc: `sandbox:
  env:
    inherit: [PATH]
servers: {}
`,
			want: "managed by the sandbox",
		},
		{
			name: "relative path",
			doc: `servers:
  local:
    enabled: true
    transport: stdio
    command: /bin/echo
    sandbox:
      read: [relative]
`,
			want: "path must be absolute",
		},
		{
			name: "broad path",
			doc: `servers:
  local:
    enabled: true
    transport: stdio
    command: /bin/echo
    sandbox:
      write: [/etc]
`,
			want: "refusing to grant",
		},
		{
			name: "http sandbox",
			doc: `servers:
  remote:
    enabled: true
    transport: http
    url: https://example.com/mcp
    sandbox:
      mode: off
`,
			want: "only valid for stdio",
		},
		{
			name: "negative limit",
			doc: `servers:
  local:
    enabled: true
    transport: stdio
    command: /bin/echo
    sandbox:
      limits:
        memory_mb: -1
`,
			want: "must not be negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(path, []byte(tt.doc), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path, true)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestValidateSandboxRejectsCredentialEnvInherit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	doc := `credentials:
  api:
    source: env
    name: API_TOKEN
sandbox:
  env:
    inherit: [API_TOKEN]
servers: {}
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path, true)
	if err == nil || !strings.Contains(err.Error(), "credential source") {
		t.Fatalf("Load error = %v", err)
	}
}
