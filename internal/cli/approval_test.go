package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

// === Approval Command Tests ==================================================

func TestApprovalLsCommand(t *testing.T) {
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

	// Empty list renders text notice and normalizes nil to [] in JSON mode.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "approval", "ls")
	if err != nil || strings.TrimSpace(out) != "No pending approvals." {
		t.Fatalf("empty approval ls text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "approval", "ls")
	if err != nil || !strings.Contains(jsonOut, `"approvals": []`) {
		t.Fatalf("empty approval ls --json: out=%q err=%v", jsonOut, err)
	}

	// Populated list escapes control chars and renders [OTP REQUIRED] banner.
	altCtrl := &fakeController{
		approvals: []control.PendingApprovalView{
			{
				ID:           "apr-9",
				ClientID:     "c1",
				Upstream:     "fs",
				Tool:         "rm",
				Tier:         "TIER_3_DESTRUCTIVE",
				RequiresOTP:  true,
				Reason:       "line1\n\x1b[31mred",
				RedactedArgs: `{"path":"/tmp\tfile"}`,
			},
		},
	}
	altSock := startMockControlServer(t, altCtrl)

	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--socket", altSock, "approval", "ls",
	)
	if err != nil {
		t.Fatalf("populated approval ls failed: %v", err)
	}
	for _, want := range []string{
		"apr-9",
		"[OTP REQUIRED]",
		`line1\n\x1b[31mred`,
		`"/tmp\tfile"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in approval ls output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("expected raw ESC byte escaped in output: %q", out)
	}

	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--socket", altSock, "--json", "approval", "ls",
	)
	if err != nil {
		t.Fatalf("populated approval ls --json failed: %v", err)
	}
	var payload struct {
		Approvals []control.PendingApprovalView `json:"approvals"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("unmarshal approval ls JSON: %v", err)
	}
	if len(payload.Approvals) != 1 || payload.Approvals[0].ID != "apr-9" {
		t.Fatalf("unexpected decoded approval JSON: %+v", payload.Approvals)
	}

	// Positional args, unreachable sockets, and write errors fail cleanly.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "approval", "ls", "extra",
	); err == nil {
		t.Fatal("expected positional argument error for approval ls")
	}
	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, _, err := runCLI(t, "", "--socket", missingSock, "approval", "ls"); err == nil {
		t.Fatal("expected error for unreachable daemon socket")
	}
	for _, args := range [][]string{
		{"--config", ws.cfgPath, "--socket", altSock, "approval", "ls"},
		{"--config", ws.cfgPath, "--socket", altSock, "--json", "approval", "ls"},
	} {
		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom write") {
			t.Fatalf("args=%v: expected write error propagation, got %v", args, err)
		}
	}
}

func TestApprovalAllowAndDenyCommands(t *testing.T) {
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

	// Allow trims ID and --otp in both text and JSON modes.
	out, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "approval", "allow", " apr-1 ", "--otp", " 654321 ",
	)
	if err != nil || strings.TrimSpace(out) != "Allowed apr-1" {
		t.Fatalf("approval allow text failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "approval", "allow", "apr-2", "--otp", "111222",
	)
	if err != nil {
		t.Fatalf("approval allow --json failed: %v", err)
	}
	var allowPayload map[string]string
	if err := json.Unmarshal([]byte(out), &allowPayload); err != nil ||
		allowPayload["status"] != "approved" ||
		allowPayload["id"] != "apr-2" {
		t.Fatalf("unexpected allow JSON: %q (%v)", out, err)
	}

	// Deny trims ID and --reason in both text and JSON modes.
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "approval", "deny", " apr-3 ", "--reason", "  no  ",
	)
	if err != nil || strings.TrimSpace(out) != "Denied apr-3" {
		t.Fatalf("approval deny text failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "approval", "deny", "apr-4", "--reason", "risky",
	)
	if err != nil {
		t.Fatalf("approval deny --json failed: %v", err)
	}
	var denyPayload map[string]string
	if err := json.Unmarshal([]byte(out), &denyPayload); err != nil ||
		denyPayload["status"] != "denied" ||
		denyPayload["id"] != "apr-4" {
		t.Fatalf("unexpected deny JSON: %q (%v)", out, err)
	}

	ctrl.mu.Lock()
	decisions := append([]string(nil), ctrl.decisions...)
	ctrl.mu.Unlock()
	wantDecisions := []string{
		"apr-1:true:654321:",
		"apr-2:true:111222:",
		"apr-3:false::no",
		"apr-4:false::risky",
	}
	if len(decisions) != len(wantDecisions) {
		t.Fatalf("decisions = %v, want %v", decisions, wantDecisions)
	}
	for i := range wantDecisions {
		if decisions[i] != wantDecisions[i] {
			t.Fatalf("decision[%d] = %q, want %q", i, decisions[i], wantDecisions[i])
		}
	}

	// Daemon errors, invalid arg counts, blank IDs, and bad sockets fail.
	ctrl.mu.Lock()
	ctrl.decideErr = errors.New("approval expired")
	ctrl.mu.Unlock()
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "approval", "allow", "apr-1",
	); err == nil || !strings.Contains(err.Error(), "approval expired") {
		t.Fatalf("expected daemon error propagation, got %v", err)
	}
	ctrl.mu.Lock()
	ctrl.decideErr = nil
	ctrl.mu.Unlock()

	for _, badArgs := range [][]string{
		{"--config", ws.cfgPath, "approval", "allow"},
		{"--config", ws.cfgPath, "approval", "allow", "a", "b"},
		{"--config", ws.cfgPath, "approval", "deny"},
		{"--config", ws.cfgPath, "approval", "deny", "a", "b"},
	} {
		if _, _, err := runCLI(t, "", badArgs...); err == nil {
			t.Fatalf("expected arg error for %v", badArgs)
		}
	}
	for _, sub := range []string{"allow", "deny"} {
		_, _, err := runCLI(t, "", "--config", ws.cfgPath, "approval", sub, "   ")
		if err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("approval %s blank id err=%v, want non-empty check", sub, err)
		}
	}
	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, _, err := runCLI(
		t, "", "--socket", missingSock, "approval", "deny", "apr-1",
	); err == nil {
		t.Fatal("expected unreachable socket error")
	}

	for _, args := range [][]string{
		{"--config", ws.cfgPath, "--json", "approval", "allow", "apr-1"},
		{"--config", ws.cfgPath, "--json", "approval", "deny", "apr-1"},
	} {
		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom write") {
			t.Fatalf("args=%v: expected write error propagation, got %v", args, err)
		}
	}
}

func TestApprovalTOTPInitCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Initial JSON creation succeeds and writes vault entry.
	out, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--json", "approval", "totp", "init",
	)
	if err != nil {
		t.Fatalf("totp init --json failed: %v", err)
	}
	var resp map[string]string
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal totp init JSON: %v", err)
	}
	if resp["status"] != "initialized" ||
		resp["account"] != "admin" ||
		resp["secret"] == "" ||
		!strings.HasPrefix(resp["otpauth_uri"], "otpauth://totp/") {
		t.Fatalf("unexpected totp init JSON: %+v", resp)
	}

	// 2. Re-running without --force fails; --force + --account succeeds.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "approval", "totp", "init",
	); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected overwrite error without --force, got %v", err)
	}

	out, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "approval", "totp", "init",
		"--force", "--account", "ops@outpost",
	)
	if err != nil ||
		!strings.Contains(out, "Stored TOTP secret") ||
		!strings.Contains(out, "ops@outpost") {
		t.Fatalf("totp init --force text failed: out=%q err=%v", out, err)
	}

	// 3. Rejects blank --account, extra positional args, and write errors.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "approval", "totp", "init", "--account", "   ",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty account error, got %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "approval", "totp", "init", "extra",
	); err == nil {
		t.Fatal("expected extra arg error for totp init")
	}

	t.Cleanup(func() { GlobalOpts = Options{} })
	cmd := NewRootCmd("test")
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"--config", ws.cfgPath, "--json", "approval", "totp", "init", "--force",
	})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom write") {
		t.Fatalf("expected JSON write error propagation, got %v", err)
	}
}

func TestEscapeTerminalText(t *testing.T) {
	if got := escapeTerminalText(""); got != "" {
		t.Fatalf("escapeTerminalText empty = %q, want empty", got)
	}
	in := "ok \u00e9\n\r\t\x1b[31m\x7f\u0085"
	want := `ok é\n\r\t\x1b[31m\x7f\x85`
	if got := escapeTerminalText(in); got != want {
		t.Fatalf("escapeTerminalText = %q, want %q", got, want)
	}
}
