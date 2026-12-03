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

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("boom write")
}

func writeMockExecutable(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	return p
}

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

	// 3. --force succeeds and emits JSON.
	oldKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(keyPath): %v", err)
	}
	out, _, err = runCLI(t, "", "--config", cfgPath, "--json", "init", "--force")
	if err != nil {
		t.Fatalf("init --force --json failed: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("unmarshal init JSON: %v\nraw: %s", err, out)
	}
	if payload["status"] != "initialized" || payload["config"] != cfgPath || payload["master_key"] != keyPath || payload["vault"] != vaultPath || payload["audit_pub"] != auditPub {
		t.Fatalf("unexpected init JSON payload: %+v", payload)
	}
	newKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile(newKey): %v", err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Fatalf("expected --force to regenerate master.key")
	}

	// 4. --force surfaces os.Remove(auditPriv) error when auditPriv cannot be removed.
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

		if _, _, err := runCLI(t, "", "--config", cfgPath, "--socket", sockPath, "init"); err != nil {
			t.Fatalf("initial init: %v", err)
		}
		auditPub := filepath.Join(tmp, "cfg", "audit.pub")
		wantPub, err := os.ReadFile(auditPub)
		if err != nil {
			t.Fatalf("ReadFile(audit.pub): %v", err)
		}

		// Simulate missing outpost.yaml + missing audit.pub while audit.key remains.
		if err := os.Remove(cfgPath); err != nil {
			t.Fatalf("Remove(cfgPath): %v", err)
		}
		if err := os.Remove(auditPub); err != nil {
			t.Fatalf("Remove(auditPub): %v", err)
		}

		if _, _, err := runCLI(t, "", "--config", cfgPath, "--socket", sockPath, "init"); err != nil {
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

		_, _, err := runCLI(t, "", "--config", cfgPath, "--socket", filepath.Join(tmp, "admin.sock"), "init", "--force")
		if err == nil || !strings.Contains(err.Error(), "remove existing audit public key") {
			t.Fatalf("expected remove existing audit public key error, got: %v", err)
		}
		if _, statErr := os.Stat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected %s not to exist after keypair failure, got err=%v", cfgPath, statErr)
		}
	})

	t.Run("relative_xdg_data_home_ignored", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("HOME", homeDir)
		t.Setenv("XDG_DATA_HOME", "relative/data")

		got, err := defaultDataDir()
		if err != nil {
			t.Fatalf("defaultDataDir: %v", err)
		}
		want := filepath.Join(homeDir, ".local", "share", "outpost")
		if got != want {
			t.Fatalf("defaultDataDir() = %q, want %q", got, want)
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
}

func TestDoctorCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions and shell mocks required")
	}

	t.Run("missing_config_still_reports_landlock_abi", func(t *testing.T) {
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		missingCfg := filepath.Join(t.TempDir(), "missing.yaml")
		out, _, err := runCLI(t, "", "--config", missingCfg, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected doctor to fail on missing config")
		}
		var rep struct {
			Healthy bool          `json:"healthy"`
			Checks  []checkResult `json:"checks"`
		}
		if uErr := json.Unmarshal([]byte(out), &rep); uErr != nil {
			t.Fatalf("unmarshal doctor JSON: %v\nraw: %s", uErr, out)
		}
		if rep.Healthy {
			t.Fatalf("expected healthy=false")
		}
		var sawLandlock, sawCfgFail bool
		for _, c := range rep.Checks {
			if c.Name == "landlock_abi" && c.OK {
				sawLandlock = true
			}
			if c.Name == "config_file" && !c.OK {
				sawCfgFail = true
			}
		}
		if !sawLandlock || !sawCfgFail {
			t.Fatalf("expected landlock_abi(ok) and config_file(fail) in %+v", rep.Checks)
		}
	})

	t.Run("healthy_and_bwrap_failure_and_permissions", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		bwrapPath := writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		// Healthy workspace.
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "doctor")
		if err != nil {
			t.Fatalf("doctor healthy failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "[OK]   bwrap_binary") || !strings.Contains(out, "[OK]   secret_vault") || !strings.Contains(out, "[OK]   audit_key") {
			t.Fatalf("unexpected doctor text output:\n%s", out)
		}

		// Failing bwrap namespace execution.
		if err := os.WriteFile(bwrapPath, []byte("#!/bin/sh\necho ns denied >&2\nexit 1\n"), 0o700); err != nil {
			t.Fatalf("WriteFile(bwrap): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected doctor failure when bwrap fails")
		}
		if !strings.Contains(out, `"name": "bwrap_sandbox"`) || !strings.Contains(out, `"ok": false`) {
			t.Fatalf("expected failing bwrap_sandbox in JSON:\n%s", out)
		}

		// Restore passing bwrap; break master.key permissions.
		if err := os.WriteFile(bwrapPath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatalf("WriteFile(bwrap): %v", err)
		}
		if err := os.Chmod(ws.keyPath, 0o644); err != nil {
			t.Fatalf("Chmod(master.key): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected doctor failure on 0644 master.key")
		}
		if !strings.Contains(out, "insecure permissions 0644") {
			t.Fatalf("expected insecure permissions diagnostic:\n%s", out)
		}
		if err := os.Chmod(ws.keyPath, 0o600); err != nil {
			t.Fatalf("Chmod(master.key): %v", err)
		}
	})

	t.Run("audit_key_fallback_and_disabled", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Security.AuditSign.PrivateKeyPath = ""
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		fallbackAuditKey := filepath.Join(filepath.Dir(ws.keyPath), "audit.key")
		if err := os.WriteFile(fallbackAuditKey, []byte("dummy"), 0o600); err != nil {
			t.Fatalf("WriteFile(fallback audit.key): %v", err)
		}
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err != nil {
			t.Fatalf("doctor with fallback audit.key failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, fallbackAuditKey) {
			t.Fatalf("expected fallback audit.key path %s in:\n%s", fallbackAuditKey, out)
		}

		cfg.Security.AuditSign.Enabled = new(false)
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		if err := os.Remove(fallbackAuditKey); err != nil {
			t.Fatalf("Remove(fallback audit.key): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err != nil {
			t.Fatalf("doctor with audit signing disabled failed: %v\n%s", err, out)
		}
		if strings.Contains(out, `"audit_key"`) {
			t.Fatalf("did not expect audit_key check when disabled:\n%s", out)
		}
	})

	t.Run("detector_readiness_checks", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		// 1. Enabled detector with missing binary and missing model/embed fails.
		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Security.Detector.Enabled = true
		cfg.Security.Detector.BinaryPath = filepath.Join(t.TempDir(), "missing-detector")
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected doctor failure for missing detector artifacts")
		}
		if !strings.Contains(out, `"detector_binary"`) || !strings.Contains(out, `"detector_model"`) {
			t.Fatalf("expected detector checks in JSON:\n%s", out)
		}

		// 2. Present binary + embed_model_dir passes embed-only readiness.
		detBin := writeMockExecutable(t, binDir, "outpost-detector", "#!/bin/sh\nexit 0\n")
		embDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(embDir, "model.onnx"), []byte("onnx"), 0o600); err != nil {
			t.Fatalf("WriteFile(model.onnx): %v", err)
		}
		if err := os.WriteFile(filepath.Join(embDir, "tokenizer.json"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("WriteFile(tokenizer.json): %v", err)
		}
		cfg.Security.Detector.BinaryPath = detBin
		cfg.Security.Detector.EmbedModelDir = embDir
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err != nil {
			t.Fatalf("doctor with ready detector embed failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, `"detector_embed_model"`) || !strings.Contains(out, "using embed_model_dir") {
			t.Fatalf("expected embed readiness details in:\n%s", out)
		}

		// 3. Missing tokenizer.json in embed_model_dir fails detector_embed_model.
		if err := os.Remove(filepath.Join(embDir, "tokenizer.json")); err != nil {
			t.Fatalf("Remove(tokenizer.json): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected failure when embed tokenizer.json missing")
		}
		if !strings.Contains(out, "invalid embed tokenizer") {
			t.Fatalf("expected invalid embed tokenizer message:\n%s", out)
		}
	})

	t.Run("printJSONTo_error_propagated", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "doctor"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "boom write") {
			t.Fatalf("expected write error to propagate, got: %v", err)
		}
	})

	t.Run("vault_perms_missing_audit_pub_and_exit_error", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		if err := os.Chmod(ws.vaultPath, 0o644); err != nil {
			t.Fatalf("Chmod(vaultPath): %v", err)
		}
		if err := os.Remove(ws.auditPub); err != nil {
			t.Fatalf("Remove(auditPub): %v", err)
		}

		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || !exitErr.Silent || exitErr.Code != 1 {
			t.Fatalf("expected silent ExitError(1), got: %T %v", err, err)
		}

		var payload struct {
			Healthy bool          `json:"healthy"`
			Checks  []checkResult `json:"checks"`
		}
		if uErr := json.Unmarshal([]byte(out), &payload); uErr != nil {
			t.Fatalf("unmarshal doctor JSON: %v\nraw:\n%s", uErr, out)
		}
		if payload.Healthy {
			t.Fatalf("expected healthy=false, got %+v", payload)
		}
		byName := make(map[string]checkResult, len(payload.Checks))
		for _, c := range payload.Checks {
			byName[c.Name] = c
		}
		if v, ok := byName["secret_vault"]; !ok || v.OK || !strings.Contains(v.Detail, "insecure permissions 0644") {
			t.Fatalf("unexpected secret_vault check: %+v", v)
		}
		if p, ok := byName["audit_pub"]; !ok || p.OK {
			t.Fatalf("expected failing audit_pub check, got: %+v", p)
		}
	})
}
