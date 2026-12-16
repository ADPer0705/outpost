package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestInitCommand(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(homeDir, ".config", "outpost")
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	cfgPath := filepath.Join(cfgDir, "outpost.yaml")
	customSock := filepath.Join(runDir, "custom.sock")

	// 1. Fresh init with explicit --socket.
	out, _, err := runCLI(t, "", "--config", cfgPath, "--socket", customSock, "init")
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if !strings.Contains(out, "Initialized Outpost:") {
		t.Fatalf("unexpected init output:\n%s", out)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if cfg.Server.AdminSocket != customSock {
		t.Fatalf("server.admin_socket = %q, want %q", cfg.Server.AdminSocket, customSock)
	}

	keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
	vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)
	auditPriv := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
	auditPub := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)

	for _, p := range []string{keyPath, vaultPath, auditPriv} {
		info, statErr := os.Stat(p)
		if statErr != nil {
			t.Fatalf("Stat(%s): %v", p, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, want 0600", p, info.Mode().Perm())
		}
	}
	if _, err := os.Stat(auditPub); err != nil {
		t.Fatalf("Stat(auditPub): %v", err)
	}

	// 2. Duplicate init without --force fails.
	_, _, err = runCLI(t, "", "--config", cfgPath, "init")
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists error, got: %v", err)
	}

	// 3. --force succeeds, warns on stderr, and emits JSON.
	oldKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(keyPath): %v", err)
	}
	var errOut string
	out, errOut, err = runCLI(t, "", "--config", cfgPath, "--json", "init", "--force")
	if err != nil {
		t.Fatalf("init --force --json failed: %v", err)
	}
	if !strings.Contains(errOut, "verification continuity") {
		t.Fatalf("expected continuity warning on stderr, got: %q", errOut)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("unmarshal init JSON: %v\nraw: %s", err, out)
	}
	if payload["status"] != "initialized" ||
		payload["config"] != cfgPath ||
		payload["master_key"] != keyPath ||
		payload["vault"] != vaultPath ||
		payload["audit_pub"] != auditPub {
		t.Fatalf("unexpected init JSON payload: %+v", payload)
	}
	newKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(newKey): %v", err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Fatalf("expected --force to regenerate master.key")
	}

	// 4. --force surfaces os.Remove(auditPriv) error if unremovable.
	if err := os.Remove(auditPriv); err != nil {
		t.Fatalf("Remove(auditPriv): %v", err)
	}
	if err := os.MkdirAll(filepath.Join(auditPriv, "nested"), 0o700); err != nil {
		t.Fatalf("MkdirAll(auditPriv): %v", err)
	}
	_, _, err = runCLI(t, "", "--config", cfgPath, "init", "--force")
	if err == nil || !strings.Contains(err.Error(), "remove existing audit key") {
		t.Fatalf("expected remove existing audit key error, got: %v", err)
	}
}

func TestInitEdgeCasesAndDataDir(t *testing.T) {
	t.Run("reconstructs_missing_audit_pub_from_existing_key", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		cfgPath := filepath.Join(tmp, "cfg", "outpost.yaml")
		sockPath := filepath.Join(tmp, "admin.sock")

		if _, _, err := runCLI(
			t, "", "--config", cfgPath, "--socket", sockPath, "init",
		); err != nil {
			t.Fatalf("initial init: %v", err)
		}
		auditPub := filepath.Join(tmp, "cfg", "audit.pub")
		wantPub, err := os.ReadFile(auditPub)
		if err != nil {
			t.Fatalf("ReadFile(audit.pub): %v", err)
		}

		// Simulate missing outpost.yaml + audit.pub while audit.key stays.
		if err := os.Remove(cfgPath); err != nil {
			t.Fatalf("Remove(cfgPath): %v", err)
		}
		if err := os.Remove(auditPub); err != nil {
			t.Fatalf("Remove(auditPub): %v", err)
		}

		if _, _, err := runCLI(
			t, "", "--config", cfgPath, "--socket", sockPath, "init",
		); err != nil {
			t.Fatalf("re-init with missing audit.pub: %v", err)
		}
		gotPub, err := os.ReadFile(auditPub)
		if err != nil {
			t.Fatalf("ReadFile(reconstructed audit.pub): %v", err)
		}
		if !bytes.Equal(gotPub, wantPub) {
			t.Fatalf("reconstructed audit.pub = %q, want %q", gotPub, wantPub)
		}
	})

	t.Run("config_not_saved_when_audit_key_step_fails", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		cfgPath := filepath.Join(tmp, "cfg", "outpost.yaml")
		auditPub := filepath.Join(tmp, "cfg", "audit.pub")
		if err := os.MkdirAll(filepath.Join(auditPub, "nested"), 0o700); err != nil {
			t.Fatalf("MkdirAll(audit.pub): %v", err)
		}

		sockPath := filepath.Join(tmp, "admin.sock")
		_, _, err := runCLI(
			t, "", "--config", cfgPath, "--socket", sockPath, "init", "--force",
		)
		if err == nil || !strings.Contains(err.Error(), "remove existing audit public key") {
			t.Fatalf("expected remove existing audit public key error, got: %v", err)
		}
		if _, statErr := os.Stat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected %s not to exist after failure, got err=%v", cfgPath, statErr)
		}
	})

	t.Run("both_audit_key_removal_errors_reported_together", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		cfgPath := filepath.Join(tmp, "cfg", "outpost.yaml")
		auditPriv := filepath.Join(tmp, "cfg", "audit.key")
		auditPub := filepath.Join(tmp, "cfg", "audit.pub")
		if err := os.MkdirAll(filepath.Join(auditPriv, "nested"), 0o700); err != nil {
			t.Fatalf("MkdirAll(audit.key): %v", err)
		}
		if err := os.MkdirAll(filepath.Join(auditPub, "nested"), 0o700); err != nil {
			t.Fatalf("MkdirAll(audit.pub): %v", err)
		}

		sockPath := filepath.Join(tmp, "admin.sock")
		_, _, err := runCLI(
			t, "", "--config", cfgPath, "--socket", sockPath, "init", "--force",
		)
		if err == nil {
			t.Fatal("expected joined removal error, got nil")
		}
		if !strings.Contains(err.Error(), "remove existing audit key") ||
			!strings.Contains(err.Error(), "remove existing audit public key") {
			t.Fatalf("expected both removal errors in one run, got: %v", err)
		}
	})

	t.Run("relative_xdg_data_home_ignored", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("HOME", homeDir)
		t.Setenv("XDG_DATA_HOME", "relative/data")

		got, err := config.DefaultDataDir()
		if err != nil {
			t.Fatalf("config.DefaultDataDir: %v", err)
		}
		want := filepath.Join(homeDir, ".local", "share", "outpost")
		if got != want {
			t.Fatalf("config.DefaultDataDir() = %q, want %q", got, want)
		}
	})

	t.Run("stat_permission_error_surfaced", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX non-root permissions required")
		}
		tmp := t.TempDir()
		lockedDir := filepath.Join(tmp, "locked")
		if err := os.MkdirAll(lockedDir, 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Chmod(lockedDir, 0o000); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })

		cfgPath := filepath.Join(lockedDir, "outpost.yaml")
		_, _, err := runCLI(t, "", "--config", cfgPath, "init")
		if err == nil || !strings.Contains(err.Error(), "stat config") {
			t.Fatalf("expected stat config permission error, got: %v", err)
		}
	})

	t.Run("read_only_config_dir_rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX non-root permissions required")
		}
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		roDir := filepath.Join(tmp, "ro-cfg")
		if err := os.MkdirAll(roDir, 0o500); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		cfgPath := filepath.Join(roDir, "outpost.yaml")
		_, _, err := runCLI(t, "", "--config", cfgPath, "init")
		if err == nil || !strings.Contains(err.Error(), "not writable") {
			t.Fatalf("expected not writable error, got: %v", err)
		}
	})

	t.Run("symlinked_config_respected_without_force", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlinks required")
		}
		tmp := t.TempDir()
		targetCfg := filepath.Join(tmp, "real-outpost.yaml")
		if err := os.WriteFile(targetCfg, []byte("server: {}\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		linkCfg := filepath.Join(tmp, "outpost.yaml")
		if err := os.Symlink(targetCfg, linkCfg); err != nil {
			t.Fatalf("Symlink: %v", err)
		}

		_, _, err := runCLI(t, "", "--config", linkCfg, "init")
		if err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("expected already exists error on symlinked config, got: %v", err)
		}
	})

	t.Run("rejects_extra_positional_args", func(t *testing.T) {
		_, _, err := runCLI(t, "", "init", "extra")
		if err == nil {
			t.Fatal("expected error for extra positional argument, got nil")
		}
	})
}
