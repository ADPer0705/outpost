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
		if !strings.Contains(out, "[OK]   bwrap_binary") ||
			!strings.Contains(out, "[OK]   secret_vault") ||
			!strings.Contains(out, "[OK]   audit_key") {
			t.Fatalf("unexpected doctor text output:\n%s", out)
		}

		// Failing bwrap namespace execution.
		badBwrap := "#!/bin/sh\necho ns denied >&2\nexit 1\n"
		if err := os.WriteFile(bwrapPath, []byte(badBwrap), 0o700); err != nil {
			t.Fatalf("WriteFile(bwrap): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected doctor failure when bwrap fails")
		}
		if !strings.Contains(out, `"name": "bwrap_sandbox"`) ||
			!strings.Contains(out, `"ok": false`) {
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

		// 1. Enabled detector with missing model dir fails detector_model.
		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Security.Detector.Enabled = true
		cfg.Security.Detector.ModelDir = filepath.Join(t.TempDir(), "missing-model")
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected doctor failure for missing detector artifacts")
		}
		if !strings.Contains(out, `"detector_model"`) {
			t.Fatalf("expected detector_model check in JSON:\n%s", out)
		}

		// 2. Populated model_dir passes detector_model.
		modelDir := t.TempDir()
		wPath := filepath.Join(modelDir, "model.safetensors")
		if err := os.WriteFile(wPath, []byte("weights"), 0o600); err != nil {
			t.Fatalf("WriteFile(model.safetensors): %v", err)
		}
		tokPath := filepath.Join(modelDir, "tokenizer.json")
		if err := os.WriteFile(tokPath, []byte("{}"), 0o600); err != nil {
			t.Fatalf("WriteFile(tokenizer.json): %v", err)
		}
		cfg.Security.Detector.ModelDir = modelDir
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err != nil {
			t.Fatalf("doctor with ready detector model failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, `"detector_model"`) || !strings.Contains(out, modelDir) {
			t.Fatalf("expected detector_model details in:\n%s", out)
		}

		// 3. Missing tokenizer.json in model_dir fails detector_model.
		if err := os.Remove(tokPath); err != nil {
			t.Fatalf("Remove(tokenizer.json): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor")
		if err == nil {
			t.Fatalf("expected failure when tokenizer.json missing")
		}
		if !strings.Contains(out, "tokenizer missing") {
			t.Fatalf("expected tokenizer missing message:\n%s", out)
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
		if !errors.As(err, &exitErr) || exitErr.Code != 1 {
			t.Fatalf("expected ExitError(1), got: %T %v", err, err)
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
		v, ok := byName["secret_vault"]
		if !ok || v.OK || !strings.Contains(v.Detail, "insecure permissions 0644") {
			t.Fatalf("unexpected secret_vault check: %+v", v)
		}
		if p, ok := byName["audit_pub"]; !ok || p.OK {
			t.Fatalf("expected failing audit_pub check, got: %+v", p)
		}
	})

	t.Run("categories_mcp_json_guard_and_failure_message", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		// Mixed-case --only categories work cleanly.
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "doctor", "--only", "Host,Security")
		if err != nil {
			t.Fatalf("mixed-case --only failed: %v\n%s", err, out)
		}

		// --mcp-json without security category must fail explicitly.
		mcpPath := filepath.Join(t.TempDir(), "mcp.json")
		_, _, err = runCLI(
			t, "", "--config", ws.cfgPath, "doctor", "--only", "host", "--mcp-json", mcpPath,
		)
		if err == nil || !strings.Contains(err.Error(), "requires the security category") {
			t.Fatalf("expected --mcp-json guard error, got: %v", err)
		}

		msg := doctorFailureMessage(false, doctorSummary{High: 1}, true)
		if !strings.Contains(msg, "diagnostic checks failed and strict high") {
			t.Fatalf("unexpected combined strict failure message: %q", msg)
		}
	})

	t.Run("empty_secret_paths_and_separate_vault_dir", func(t *testing.T) {
		ws := initTestWorkspace(t)
		binDir := t.TempDir()
		writeMockExecutable(t, binDir, "bwrap", "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		// 1. Separate vault dir with 0755 fails vault_dir; 0700 passes.
		vaultDir := filepath.Join(t.TempDir(), "vault-store")
		if err := os.MkdirAll(vaultDir, 0o755); err != nil {
			t.Fatal(err)
		}
		movedVault := filepath.Join(vaultDir, "secrets.enc")
		rawVault, err := os.ReadFile(ws.vaultPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(movedVault, rawVault, 0o600); err != nil {
			t.Fatal(err)
		}

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Secrets.VaultPath = movedVault
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor", "--only", "config")
		if err == nil || !strings.Contains(out, `"name": "vault_dir"`) ||
			!strings.Contains(out, "insecure permissions 0755") {
			t.Fatalf("expected failing vault_dir check, got err=%v out=%s", err, out)
		}
		if err := os.Chmod(vaultDir, 0o700); err != nil {
			t.Fatal(err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "doctor", "--only", "config")
		if err != nil || !strings.Contains(out, `"name": "vault_dir"`) {
			t.Fatalf("expected passing vault_dir after chmod 0700, got err=%v out=%s", err, out)
		}

		// 2. Empty master_key_path fails master_key without checking ".".
		r := doctorReport{allOK: true}
		cfgEmptyKey := &config.Config{
			Secrets: config.SecretsConfig{MasterKeyPath: "   ", VaultPath: movedVault},
		}
		r.checkSecrets(cfgEmptyKey)
		if r.allOK || len(r.checks) != 1 || r.checks[0].Name != "master_key" {
			t.Fatalf("expected single failing master_key check, got %+v", r.checks)
		}

		// 3. Empty vault_path fails secret_vault after master_key passes.
		r2 := doctorReport{allOK: true}
		cfgEmptyVault := &config.Config{
			Secrets: config.SecretsConfig{MasterKeyPath: ws.keyPath, VaultPath: ""},
		}
		r2.checkSecrets(cfgEmptyVault)
		if r2.allOK || r2.checks[len(r2.checks)-1].Name != "secret_vault" {
			t.Fatalf("expected failing secret_vault check, got %+v", r2.checks)
		}
	})

	t.Run("accepted_risk_findings_reported_and_healthy", func(t *testing.T) {
		ws := initTestWorkspace(t)
		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Upstreams["docker-mcp"] = config.UpstreamConfig{
			Transport: "stdio",
			Command:   "docker-mcp",
			Sandbox:   config.SandboxConfig{Enabled: false},
		}
		cfg.Security.AcceptedRisks = []config.AcceptedRiskConfig{
			{
				Code:   "UNSANDBOXED_STDIO",
				Target: "upstreams.docker-mcp",
				Reason: "Host Docker socket reviewed locally",
			},
		}
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		textOut, _, err := runCLI(
			t, "", "--config", ws.cfgPath, "doctor", "--only", "security",
		)
		if err != nil || !strings.Contains(textOut, "[ACCEPTED]") {
			t.Fatalf("expected [ACCEPTED] line with exit 0, got err=%v\n%s", err, textOut)
		}

		jsonOut, _, err := runCLI(
			t, "", "--config", ws.cfgPath, "--json", "doctor", "--only", "security",
		)
		if err != nil {
			t.Fatalf("expected doctor --json healthy with accepted risk, got %v\n%s", err, jsonOut)
		}
		var rep struct {
			Healthy bool          `json:"healthy"`
			Summary doctorSummary `json:"summary"`
		}
		if uErr := json.Unmarshal([]byte(jsonOut), &rep); uErr != nil {
			t.Fatal(uErr)
		}
		if !rep.Healthy || rep.Summary.Critical != 0 || rep.Summary.Accepted != 1 {
			t.Fatalf("unexpected accepted summary: %+v", rep)
		}
	})
}
