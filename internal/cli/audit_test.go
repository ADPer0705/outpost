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
)

// === Audit Command Tests =====================================================

func TestAuditTailCommand(t *testing.T) {
	ws := initTestWorkspace(t)
	now := time.Now().UTC()
	ctrl := &fakeController{
		auditEvents: []audit.Event{
			{
				Timestamp:  now,
				ClientID:   "cli-a",
				Method:     "tools/call",
				Upstream:   "fs",
				Tool:       "read_file",
				Verdict:    "ALLOW",
				DurationMs: 4,
			},
		},
		auditLiveEvents: []audit.Event{
			{
				Timestamp:  now.Add(10 * time.Millisecond),
				ClientID:   "cli-b",
				Method:     "tools/call",
				Upstream:   "git",
				Tool:       "status",
				Verdict:    "DENY",
				Reason:     "policy rule denied",
				DurationMs: 1,
			},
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

	t.Run("buffered_text_json_and_ring_buffer_note", func(t *testing.T) {
		out, errOut, err := runCLI(
			t, "", "--config", ws.cfgPath, "audit", "tail", "-n", "10",
		)
		if err != nil {
			t.Fatalf("audit tail text failed: %v", err)
		}
		if errOut != "" || !strings.Contains(out, "fs__read_file") {
			t.Fatalf("unexpected tail text out=%q err=%q", out, errOut)
		}

		out, errOut, err = runCLI(
			t, "", "--config", ws.cfgPath, "audit", "tail", "-n", "101",
		)
		if err != nil ||
			!strings.Contains(errOut, "at most 100 recent entries") ||
			!strings.Contains(out, "fs__read_file") {
			t.Fatalf("expected ring buffer note on stderr, out=%q err=%q e=%v", out, errOut, err)
		}

		out, errOut, err = runCLI(
			t, "", "--config", ws.cfgPath, "--json", "audit", "tail", "-n", "101",
		)
		if err != nil {
			t.Fatalf("audit tail --json failed: %v", err)
		}
		if errOut != "" {
			t.Fatalf("expected --json to suppress stderr note, got %q", errOut)
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(out), &ev); err != nil {
			t.Fatalf("unmarshal tail JSON: %v\n%s", err, out)
		}
		if ev.Upstream != "fs" || ev.Tool != "read_file" {
			t.Fatalf("unexpected decoded audit JSON: %+v", ev)
		}
	})

	t.Run("follow_cancellation_and_validation_errors", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()
		out, _, err := runCLIContext(
			t, ctx, "", "--config", ws.cfgPath, "audit", "tail", "-f",
		)
		if err != nil {
			t.Fatalf("audit tail -f cancel expected nil error, got %v", err)
		}
		if !strings.Contains(out, "fs__read_file") ||
			!strings.Contains(out, "git__status") ||
			!strings.Contains(out, "policy rule denied") {
			t.Fatalf("audit tail -f missed buffered or live event:\n%s", out)
		}

		if _, _, err := runCLI(
			t, "", "--config", ws.cfgPath, "audit", "tail", "-n", "-1",
		); err == nil || !strings.Contains(err.Error(), "--lines must be >= 0") {
			t.Fatalf("expected --lines >= 0 error, got %v", err)
		}

		if _, _, err := runCLI(
			t, "", "--config", ws.cfgPath, "audit", "tail", "extra",
		); err == nil {
			t.Fatal("expected positional argument error")
		}

		if _, _, err := runCLI(
			t, "", "--config", ws.cfgPath, "--socket", "   ", "audit", "tail",
		); err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("expected empty socket error, got %v", err)
		}

		missingSock := filepath.Join(t.TempDir(), "missing.sock")
		if _, _, err := runCLI(t, "", "--socket", missingSock, "audit", "tail"); err == nil {
			t.Fatal("expected unreachable socket error")
		}
	})

	t.Run("stdout_write_errors_stop_stream", func(t *testing.T) {
		for _, args := range [][]string{
			{"--config", ws.cfgPath, "audit", "tail", "-n", "1"},
			{"--config", ws.cfgPath, "--json", "audit", "tail", "-n", "1"},
		} {
			t.Cleanup(func() { GlobalOpts = Options{} })
			cmd := NewRootCmd("test")
			cmd.SetOut(failingWriter{})
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(args)
			if err := cmd.Execute(); err == nil ||
				!strings.Contains(err.Error(), "boom write") {
				t.Fatalf("args=%v: expected write error, got %v", args, err)
			}
		}
	})
}

func TestAuditVerify(t *testing.T) {
	t.Run("empty_valid_config_fallback_and_tampered", func(t *testing.T) {
		ws := initTestWorkspace(t)
		signer, err := audit.LoadOrCreateSigner(ws.auditPriv, ws.auditPub)
		if err != nil {
			t.Fatalf("LoadOrCreateSigner: %v", err)
		}

		// Empty audit file emits warning in text and empty:true in JSON.
		if err := os.WriteFile(ws.auditLog, nil, 0o600); err != nil {
			t.Fatalf("WriteFile empty audit: %v", err)
		}
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "audit", "verify")
		if err != nil || !strings.Contains(out, "is empty (0 events verified)") {
			t.Fatalf("expected empty log warning, out=%q err=%v", out, err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "audit", "verify")
		if err != nil {
			t.Fatalf("empty audit verify --json failed: %v", err)
		}
		var emptyResp map[string]any
		if err := json.Unmarshal([]byte(out), &emptyResp); err != nil ||
			emptyResp["valid"] != true ||
			emptyResp["empty"] != true ||
			emptyResp["file"] != ws.auditLog {
			t.Fatalf("unexpected empty verify JSON: %q (%v)", out, err)
		}

		// Write one signed event and verify explicit flags + $VAR expansion.
		logger, err := audit.NewSignedLogger(ws.auditLog, signer)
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
			DurationMs: 2,
		})
		if err := logger.Close(); err != nil {
			t.Fatalf("logger.Close: %v", err)
		}

		t.Setenv("AUDIT_TEST_DIR", filepath.Dir(ws.auditLog))
		t.Setenv("AUDIT_PUB_DIR", filepath.Dir(ws.auditPub))
		out, _, err = runCLI(
			t, "",
			"--config", filepath.Join(t.TempDir(), "missing.yaml"),
			"audit", "verify",
			"--file", "$AUDIT_TEST_DIR/"+filepath.Base(ws.auditLog),
			"--pub", "$AUDIT_PUB_DIR/"+filepath.Base(ws.auditPub),
		)
		if err != nil || !strings.Contains(out, "Audit chain verified OK (1 events") {
			t.Fatalf("explicit flags audit verify failed: out=%q err=%v", out, err)
		}

		// Config fallback to <master_key_dir>/audit.pub when PublicKeyPath="".
		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Security.AuditSign.PublicKeyPath = ""
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		pubBytes, err := os.ReadFile(ws.auditPub)
		if err != nil {
			t.Fatalf("ReadFile(auditPub): %v", err)
		}
		fallbackPub := filepath.Join(filepath.Dir(ws.keyPath), "audit.pub")
		if err := os.WriteFile(fallbackPub, pubBytes, 0o644); err != nil {
			t.Fatalf("WriteFile(fallbackPub): %v", err)
		}
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "audit", "verify")
		if err != nil {
			t.Fatalf("config fallback verify --json failed: %v", err)
		}
		var okResp map[string]any
		if err := json.Unmarshal([]byte(out), &okResp); err != nil ||
			okResp["valid"] != true ||
			okResp["empty"] != false ||
			okResp["file"] != ws.auditLog {
			t.Fatalf("unexpected verify --json payload: %q (%v)", out, err)
		}

		// Tampered log: text returns raw error; --json returns ExitError(1).
		rawLog, err := os.ReadFile(ws.auditLog)
		if err != nil {
			t.Fatalf("ReadFile(auditLog): %v", err)
		}
		tampered := strings.Replace(string(rawLog), `"read_file"`, `"write_file"`, 1)
		if err := os.WriteFile(ws.auditLog, []byte(tampered), 0o600); err != nil {
			t.Fatalf("WriteFile tampered: %v", err)
		}
		if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "audit", "verify"); err == nil {
			t.Fatal("expected tamper error in text mode")
		} else if _, isExit := errors.AsType[*ExitError](err); isExit {
			t.Fatalf("text mode should return raw error, not ExitError: %v", err)
		}

		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "audit", "verify")
		exitErr, isExit := errors.AsType[*ExitError](err)
		if !isExit || exitErr.Code != 1 {
			t.Fatalf("expected ExitError(1) in JSON tamper mode, got %T %v", err, err)
		}
		var failResp map[string]any
		if uErr := json.Unmarshal([]byte(out), &failResp); uErr != nil ||
			failResp["valid"] != false ||
			failResp["file"] != ws.auditLog {
			t.Fatalf("unexpected failure JSON: %q (%v)", out, uErr)
		}

		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--config", ws.cfgPath, "--json", "audit", "verify"})
		if err := cmd.Execute(); err == nil ||
			!strings.Contains(err.Error(), "write json: boom write") {
			t.Fatalf("expected combined verify + json write error, got %v", err)
		}
	})

	t.Run("flag_and_config_validation_errors", func(t *testing.T) {
		ws := initTestWorkspace(t)

		if _, _, err := runCLI(
			t, "", "--config", ws.cfgPath, "audit", "verify", "extra",
		); err == nil {
			t.Fatal("expected positional argument error")
		}

		for _, args := range [][]string{
			{"--config", ws.cfgPath, "audit", "verify", "--file", ""},
			{"--config", ws.cfgPath, "audit", "verify", "--file", "   "},
			{"--config", ws.cfgPath, "audit", "verify", "--pub", ""},
			{"--config", ws.cfgPath, "audit", "verify", "--pub", "   "},
		} {
			if _, _, err := runCLI(t, "", args...); err == nil ||
				!strings.Contains(err.Error(), "must not be empty") {
				t.Fatalf("args=%v: expected empty flag error, got %v", args, err)
			}
		}

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Observability.AuditLog = ""
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "audit", "verify"); err == nil ||
			!strings.Contains(err.Error(), "audit log path not configured") {
			t.Fatalf("expected missing audit_log error, got %v", err)
		}

		cfg.Observability.AuditLog = ws.auditLog
		cfg.Security.AuditSign.PublicKeyPath = ""
		cfg.Secrets.MasterKeyPath = ""
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "audit", "verify"); err == nil ||
			!strings.Contains(err.Error(), "audit public key path not configured") {
			t.Fatalf("expected missing public_key_path error, got %v", err)
		}
	})
}

func TestFormatAuditEventLine(t *testing.T) {
	line := formatAuditEventLine(audit.Event{
		ClientID:   "op",
		Method:     "control/reload",
		Verdict:    "ALLOW",
		DurationMs: 2,
	})
	if !strings.HasPrefix(line, "--:--:--.---") ||
		!strings.Contains(line, "control/reload") ||
		!strings.HasSuffix(line, "(2ms)") {
		t.Fatalf("unexpected zero-time method line: %q", line)
	}

	ts := time.Date(2026, 12, 17, 10, 0, 0, 123000000, time.UTC)
	cases := []struct {
		name string
		ev   audit.Event
		want string
	}{
		{
			name: "upstream_and_tool",
			ev: audit.Event{
				Timestamp: ts, ClientID: "c1", Method: "tools/call",
				Upstream: "fs", Tool: "read_file", Verdict: "ALLOW",
			},
			want: "fs__read_file",
		},
		{
			name: "upstream_only",
			ev: audit.Event{
				Timestamp: ts, ClientID: "c1", Method: "tools/list",
				Upstream: "fs", Verdict: "ALLOW",
			},
			want: "fs",
		},
		{
			name: "tool_only",
			ev: audit.Event{
				Timestamp: ts, ClientID: "c1", Method: "tools/call",
				Tool: "status", Verdict: "DENY", Reason: "blocked",
			},
			want: "status",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatAuditEventLine(tc.ev)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("formatAuditEventLine = %q, missing %q", got, tc.want)
			}
			if tc.ev.Reason != "" && !strings.HasSuffix(got, "  "+tc.ev.Reason) {
				t.Fatalf("missing trailing reason in %q", got)
			}
		})
	}
}
