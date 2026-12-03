package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
)

func TestAuditVerifyCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	signer, err := audit.LoadOrCreateSigner(ws.auditPriv, ws.auditPub)
	if err != nil {
		t.Fatalf("LoadOrCreateSigner: %v", err)
	}
	logger, err := audit.NewSignedLogger(ws.auditLog, "", signer)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	logger.Record(audit.Event{
		Timestamp:  time.Now().UTC(),
		TraceID:    "t1",
		ClientID:   "c1",
		Method:     "tools/call",
		Upstream:   "fs",
		Tool:       "read_file",
		Verdict:    "ALLOW",
		DurationMs: 3,
	})
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close: %v", err)
	}

	// 1. Valid chain via explicit --file/--pub (including $VAR expansion and no config).
	t.Setenv("OUTPOST_TEST_AUDIT_DIR", filepath.Dir(ws.auditLog))
	t.Setenv("OUTPOST_TEST_PUB_DIR", filepath.Dir(ws.auditPub))
	out, _, err := runCLI(t, "",
		"--config", filepath.Join(t.TempDir(), "missing.yaml"),
		"audit", "verify",
		"--file", "$OUTPOST_TEST_AUDIT_DIR/"+filepath.Base(ws.auditLog),
		"--pub", "$OUTPOST_TEST_PUB_DIR/"+filepath.Base(ws.auditPub),
	)
	if err != nil || !strings.Contains(out, "Audit chain verified OK (1 events") {
		t.Fatalf("audit verify explicit failed: out=%q err=%v", out, err)
	}

	// 2. Fallback audit.pub via MasterKeyPath dir when PublicKeyPath is blank.
	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Security.AuditSign.PublicKeyPath = ""
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	fallbackPub := filepath.Join(filepath.Dir(ws.keyPath), "audit.pub")
	pubBytes, err := os.ReadFile(ws.auditPub)
	if err != nil {
		t.Fatalf("ReadFile(auditPub): %v", err)
	}
	if err := os.WriteFile(fallbackPub, pubBytes, 0o644); err != nil {
		t.Fatalf("WriteFile(fallbackPub): %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "audit", "verify")
	if err != nil {
		t.Fatalf("audit verify fallback --json failed: %v", err)
	}
	var okResp map[string]any
	if err := json.Unmarshal([]byte(out), &okResp); err != nil || okResp["valid"] != true {
		t.Fatalf("unexpected verify JSON: %q (%v)", out, err)
	}

	// 3. Tampered log returns verification error and emits valid:false JSON.
	rawLog, err := os.ReadFile(ws.auditLog)
	if err != nil {
		t.Fatalf("ReadFile(auditLog): %v", err)
	}
	tampered := strings.Replace(string(rawLog), `"read_file"`, `"write_file"`, 1)
	if err := os.WriteFile(ws.auditLog, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile(tampered): %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "audit", "verify")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || !exitErr.Silent || exitErr.Code != 1 {
		t.Fatalf("expected silent ExitError(1) on tampered audit log, got: %T %v", err, err)
	}
	var failResp map[string]any
	if uErr := json.Unmarshal([]byte(out), &failResp); uErr != nil || failResp["valid"] != false {
		t.Fatalf("expected valid:false JSON before error, got %q (%v)", out, uErr)
	}

	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "audit", "verify", "extra")
	if err == nil {
		t.Fatalf("expected error for unexpected positional arg on audit verify")
	}

	// 4. Failing stdout preserves primary verification error alongside JSON write error.
	t.Cleanup(func() { GlobalOpts = Options{} })
	cmd := NewRootCmd("test")
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "audit", "verify"})
	err = cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "write json: boom write") {
		t.Fatalf("expected combined verification + json write error, got: %v", err)
	}
}

func TestModelsCommands(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheDir)

	// 1. Empty cache shows not installed.
	out, _, err := runCLI(t, "", "models", "ls")
	if err != nil {
		t.Fatalf("models ls failed: %v", err)
	}
	if !strings.Contains(out, detector.DefaultModel) || !strings.Contains(out, "status=not installed") {
		t.Fatalf("unexpected models ls output:\n%s", out)
	}

	if _, _, err = runCLI(t, "", "models", "ls", "extra"); err == nil {
		t.Fatalf("expected models ls with extra arg to fail")
	}

	out, _, err = runCLI(t, "", "--json", "models", "ls")
	if err != nil || !strings.Contains(out, `"models"`) || !strings.Contains(out, `"installed": false`) {
		t.Fatalf("models ls --json failed: out=%q err=%v", out, err)
	}

	// 2. Populated cache directory reports installed.
	m, err := detector.LookupModel(detector.DefaultModel)
	if err != nil {
		t.Fatalf("LookupModel(%s) failed: %v", detector.DefaultModel, err)
	}
	v, err := m.Variant(detector.DefaultVariant)
	if err != nil {
		t.Fatalf("Variant(%s) failed: %v", detector.DefaultVariant, err)
	}
	modelDir := filepath.Join(cacheDir, "outpost", "models", m.ID, m.Revision, v.Name)
	if err := os.MkdirAll(modelDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for _, f := range v.Files {
		if err := os.WriteFile(filepath.Join(modelDir, f.LocalName), []byte("ok"), 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", f.LocalName, err)
		}
	}
	out, _, err = runCLI(t, "", "models", "ls")
	if err != nil || !strings.Contains(out, "status=installed") {
		t.Fatalf("expected installed status, out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--json", "models", "ls")
	if err != nil || !strings.Contains(out, `"installed": true`) || !strings.Contains(out, modelDir) {
		t.Fatalf("expected installed/dir in models ls --json, out=%q err=%v", out, err)
	}

	// 3. models pull error paths.
	if _, _, err = runCLI(t, "", "models", "pull", "   "); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected blank model id error, got: %v", err)
	}
	if _, _, err = runCLI(t, "", "models", "pull", "--variant", "   "); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected blank variant error, got: %v", err)
	}
	_, _, err = runCLI(t, "", "models", "pull", "unknown-model-xyz")
	if err == nil {
		t.Fatalf("expected error for unknown model")
	}
	_, _, err = runCLI(t, "", "models", "pull", detector.DefaultModel, "--variant", "bogus")
	if err == nil {
		t.Fatalf("expected error for unknown variant")
	}

	// 4. models pull success paths using pullModel hook (restored on cleanup).
	origPull := pullModel
	t.Cleanup(func() { pullModel = origPull })
	pullModel = func(ctx context.Context, modelID, variant string, progress func(file string, written, total int64)) (detector.Resolved, error) {
		if ctx == nil {
			return detector.Resolved{}, errors.New("nil context")
		}
		if modelID != m.ID || variant != v.Name {
			return detector.Resolved{}, errors.New("unexpected model or variant: " + modelID + "/" + variant)
		}
		if progress != nil {
			progress("model.onnx", 10, 10)
		}
		return detector.Resolved{
			Model:   m,
			Variant: v,
			Dir:     modelDir,
		}, nil
	}

	out, _, err = runCLI(t, "", "models", "pull")
	if err != nil || !strings.Contains(out, "Downloaded model.onnx (10 bytes)") || !strings.Contains(out, "Verified and installed "+m.ID) {
		t.Fatalf("models pull text failed: out=%q err=%v", out, err)
	}

	out, _, err = runCLI(t, "", "--json", "models", "pull", " "+detector.DefaultModel+" ", "--variant", " "+detector.DefaultVariant+" ")
	if err != nil || !strings.Contains(out, `"status": "ready"`) {
		t.Fatalf("models pull --json failed: out=%q err=%v", out, err)
	}
}

func TestSandboxShimErrorPath(t *testing.T) {
	// Missing "--" returns a silent ExitError(1) and writes to cmd.ErrOrStderr() without calling syscall.Exec.
	_, stderr, err := runCLI(t, "", "__sandbox-exec", "--invalid")
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || !exitErr.Silent || exitErr.Code != 1 {
		t.Fatalf("expected silent ExitError(1) when command args are invalid, got: %T %v", err, err)
	}
	if !strings.Contains(stderr, "outpost sandbox shim:") {
		t.Fatalf("expected sandbox shim stderr prefix, got %q", stderr)
	}

	// DisableFlagParsing passes --help through to RunShim rather than printing Cobra usage.
	stdout, stderr, err := runCLI(t, "", "__sandbox-exec", "--help")
	if !errors.As(err, &exitErr) || !exitErr.Silent || exitErr.Code != 1 {
		t.Fatalf("expected silent ExitError(1) for --help passthrough, got: %T %v", err, err)
	}
	if stdout != "" || !strings.Contains(stderr, "outpost sandbox shim:") {
		t.Fatalf("expected shim error without Cobra usage: stdout=%q stderr=%q", stdout, stderr)
	}
}
