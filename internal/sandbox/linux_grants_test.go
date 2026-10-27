//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestCommandRejectsSensitiveGrant(t *testing.T) {
	if _, err := Preflight(); err != nil {
		t.Skipf("sandbox unavailable on this host: %v", err)
	}
	_, cleanup, err := Command(CommandOptions{
		Name: "sensitive",
		Server: config.Server{
			Transport: config.TransportStdio,
			Command:   "/bin/true",
			Sandbox:   &config.Sandbox{Read: []string{"/etc/shadow"}},
		},
		Global:     config.Sandbox{Mode: config.SandboxModeEnforce, Network: config.SandboxNetworkNone},
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
	})
	if cleanup != nil {
		defer cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("expected a sensitive-path rejection, got %v", err)
	}
}

func TestCommandRejectsWritableConfigPath(t *testing.T) {
	base := t.TempDir()
	configPath := filepath.Join(base, "config.yaml")
	if err := os.WriteFile(configPath, []byte("servers: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cleanup, err := Command(CommandOptions{
		Name: "control",
		Server: config.Server{
			Transport: config.TransportStdio,
			Command:   "/bin/true",
			Sandbox:   &config.Sandbox{Write: []string{base}},
		},
		Global:     config.Sandbox{Mode: config.SandboxModeEnforce, Network: config.SandboxNetworkNone},
		ConfigPath: configPath,
	})
	if cleanup != nil {
		defer cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), "outpost config") {
		t.Fatalf("expected a control-path rejection, got %v", err)
	}
}

func TestRejectWritableControlPathsProtectsBubblewrap(t *testing.T) {
	helperDir := t.TempDir()
	configDir := t.TempDir()
	bwrapDir := t.TempDir()
	err := rejectWritableControlPaths(
		filepath.Join(helperDir, "outpost"),
		filepath.Join(bwrapDir, "bwrap"),
		filepath.Join(configDir, "config.yaml"),
		"",
		"",
		[]string{bwrapDir},
	)
	if err == nil || !strings.Contains(err.Error(), "bubblewrap") {
		t.Fatalf("expected a bubblewrap control-path rejection, got %v", err)
	}
}

func TestResolveGrantsWriteSupersedesRead(t *testing.T) {
	dir := t.TempDir()
	read, write, err := resolveGrants(EffectiveConfig{Read: []string{dir}, Write: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 0 || len(write) != 1 || write[0] != dir {
		t.Fatalf("grants: read=%v write=%v", read, write)
	}
}
