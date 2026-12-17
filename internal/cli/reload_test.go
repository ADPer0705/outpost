package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestReloadCommand(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{}
	sock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = sock
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// Plain-text output targets cfg.Server.AdminSocket via --config.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "reload")
	if err != nil || strings.TrimSpace(out) != "Configuration reloaded." {
		t.Fatalf("reload text failed: out=%q err=%v", out, err)
	}

	// Explicit --socket overrides cfg.Server.AdminSocket.
	altCtrl := &fakeController{}
	altSock := startMockControlServer(t, altCtrl)
	out, _, err = runCLI(
		t,
		"",
		"--config",
		ws.cfgPath,
		"--socket",
		altSock,
		"reload",
	)
	if err != nil || strings.TrimSpace(out) != "Configuration reloaded." {
		t.Fatalf("reload --socket override failed: out=%q err=%v", out, err)
	}

	// JSON output decodes cleanly to {"status": "reloaded"}.
	jsonOut, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "reload")
	if err != nil {
		t.Fatalf("reload --json failed: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("unmarshal reload JSON: %v", err)
	}
	if payload["status"] != "reloaded" {
		t.Fatalf("unexpected reload JSON payload: %+v", payload)
	}

	// Propagates daemon reload error to caller.
	ctrl.mu.Lock()
	ctrl.reloadErr = errors.New("strict_audit_boot rejected config")
	ctrl.mu.Unlock()
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "reload"); err == nil ||
		!strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf("expected daemon reload error propagation, got %v", err)
	}
	ctrl.mu.Lock()
	ctrl.reloadErr = nil
	ctrl.mu.Unlock()

	// Rejects positional arguments, blank --socket, and unreachable sockets.
	if _, _, err := runCLI(
		t,
		"",
		"--config",
		ws.cfgPath,
		"reload",
		"extra",
	); err == nil {
		t.Fatal("expected positional argument error for reload")
	}
	if _, _, err := runCLI(
		t,
		"",
		"--config",
		ws.cfgPath,
		"--socket",
		"   ",
		"reload",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty socket error, got %v", err)
	}
	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, _, err := runCLI(t, "", "--socket", missingSock, "reload"); err == nil {
		t.Fatal("expected error for unreachable daemon socket")
	}

	// Propagates JSON output write errors via printJSONTo.
	t.Cleanup(func() { GlobalOpts = Options{} })
	cmd := NewRootCmd("test")
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "reload"})
	if err := cmd.Execute(); err == nil ||
		!strings.Contains(err.Error(), "boom write") {
		t.Fatalf("expected JSON write error propagation, got %v", err)
	}
}
