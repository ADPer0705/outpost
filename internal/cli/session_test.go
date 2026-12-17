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

// === Session Subcommand Tests ================================================

func TestSessionLsCommand(t *testing.T) {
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

	// Empty session list renders text notice and normalizes nil to [] in JSON.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "session", "ls")
	if err != nil || strings.TrimSpace(out) != "No active sessions." {
		t.Fatalf("empty session ls text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "session", "ls")
	if err != nil || !strings.Contains(jsonOut, `"sessions": []`) {
		t.Fatalf("empty session ls --json: out=%q err=%v", jsonOut, err)
	}

	// Populated list sorts by (SessionID, ClientID, SessionKey).
	ctrl.mu.Lock()
	ctrl.sessions = []control.SessionView{
		{
			SessionKey:             "c2:sess-b",
			ClientID:               "c2",
			SessionID:              "sess-b",
			State:                  "ELEVATED",
			RiskScore:              45,
			UntrustedInputIngested: true,
			MaxSensitivityRead:     "CONFIDENTIAL",
			PostUntrustedSinkCalls: 2,
		},
		{
			SessionKey:             "c2:sess-a",
			ClientID:               "c2",
			SessionID:              "sess-a",
			State:                  "CLEAN",
			RiskScore:              0,
			MaxSensitivityRead:     "INTERNAL",
			PostUntrustedSinkCalls: 0,
		},
		{
			SessionKey:             "c1:sess-a",
			ClientID:               "c1",
			SessionID:              "sess-a",
			State:                  "QUARANTINE",
			RiskScore:              88,
			UntrustedInputIngested: true,
			MaxSensitivityRead:     "SECRET",
			PostUntrustedSinkCalls: 3,
		},
	}
	ctrl.mu.Unlock()

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "ls")
	if err != nil {
		t.Fatalf("populated session ls failed: %v", err)
	}
	for _, want := range []string{
		"key=c1:sess-a",
		"state=QUARANTINE",
		"risk= 88",
		"untrusted=true",
		"sink_calls=3",
		"max_sens=SECRET",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in session ls text:\n%s", want, out)
		}
	}

	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--socket", sock, "--json", "session", "ls",
	)
	if err != nil {
		t.Fatalf("populated session ls --json failed: %v", err)
	}
	var payload struct {
		Sessions []control.SessionView `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("unmarshal session ls JSON: %v", err)
	}
	if len(payload.Sessions) != 3 ||
		payload.Sessions[0].SessionKey != "c1:sess-a" ||
		payload.Sessions[1].SessionKey != "c2:sess-a" ||
		payload.Sessions[2].SessionKey != "c2:sess-b" {
		t.Fatalf("unexpected sorted session order: %+v", payload.Sessions)
	}

	// Rejects positional args, unreachable sockets, and write failures.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "session", "ls", "extra",
	); err == nil {
		t.Fatal("expected positional argument error for session ls")
	}
	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, _, err := runCLI(t, "", "--socket", missingSock, "session", "ls"); err == nil {
		t.Fatal("expected error for unreachable daemon socket")
	}
	for _, args := range [][]string{
		{"--config", ws.cfgPath, "session", "ls"},
		{"--config", ws.cfgPath, "--json", "session", "ls"},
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

func TestSessionResetCommand(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{
		sessions: []control.SessionView{
			{SessionKey: "c1:sess-1", ClientID: "c1", SessionID: "sess-1", State: "ELEVATED"},
			{SessionKey: "c2:sess-2", ClientID: "c2", SessionID: "sess-2", State: "CLEAN"},
		},
	}
	sock := startMockControlServer(t, ctrl)

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = sock
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// Trims whitespace around session-id and renders text / JSON confirmation.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "session", "reset", "  sess-1  ")
	if err != nil || strings.TrimSpace(out) != "Reset session sess-1" {
		t.Fatalf("session reset text failed: out=%q err=%v", out, err)
	}

	altCtrl := &fakeController{
		sessions: []control.SessionView{
			{SessionKey: "c2:sess-2", ClientID: "c2", SessionID: "sess-2", State: "CLEAN"},
		},
	}
	altSock := startMockControlServer(t, altCtrl)
	jsonOut, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "--socket", altSock, "--json",
		"session", "reset", "c2:sess-2",
	)
	if err != nil {
		t.Fatalf("session reset --json failed: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("unmarshal session reset JSON: %v", err)
	}
	if payload["status"] != "reset" || payload["session_id"] != "c2:sess-2" {
		t.Fatalf("unexpected session reset JSON: %+v", payload)
	}

	// Propagates daemon error and rejects invalid arg counts / blank IDs.
	ctrl.mu.Lock()
	ctrl.resetSessErr = errors.New(`unknown session "missing"`)
	ctrl.mu.Unlock()
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "session", "reset", "missing",
	); err == nil || !strings.Contains(err.Error(), "unknown session") {
		t.Fatalf("expected daemon reset error, got %v", err)
	}

	for _, badArgs := range [][]string{
		{"--config", ws.cfgPath, "session", "reset"},
		{"--config", ws.cfgPath, "session", "reset", "a", "b"},
	} {
		if _, _, err := runCLI(t, "", badArgs...); err == nil {
			t.Fatalf("expected arg error for %v", badArgs)
		}
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "session", "reset", "   ",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected blank session id error, got %v", err)
	}

	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, _, err := runCLI(
		t, "", "--socket", missingSock, "session", "reset", "sess-1",
	); err == nil {
		t.Fatal("expected error for unreachable daemon socket")
	}

	ctrl.mu.Lock()
	ctrl.resetSessErr = nil
	ctrl.mu.Unlock()
	t.Cleanup(func() { GlobalOpts = Options{} })
	cmd := NewRootCmd("test")
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "session", "reset", "sess-1"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom write") {
		t.Fatalf("expected JSON write error propagation, got %v", err)
	}
}
