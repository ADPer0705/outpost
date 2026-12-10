package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func TestControlPlaneCommands(t *testing.T) {
	ws := initTestWorkspace(t)
	ctrl := &fakeController{
		status: control.DaemonStatus{
			Version:    "2.0.0-test",
			PID:        1234,
			UptimeSec:  99,
			ListenAddr: "127.0.0.1:30000",
			SocketPath: "/tmp/admin.sock",
			Upstreams: []control.UpstreamStatus{
				{Name: "fs", Transport: "stdio", State: "running", PID: 55, ToolCount: 3, RestartCount: 1},
			},
		},
		upstreams: []control.UpstreamStatus{
			{Name: "fs", Transport: "stdio", State: "running", PID: 55, ToolCount: 3},
		},
		approvals: []control.PendingApprovalView{
			{ID: "apr-1", ClientID: "c1", Upstream: "fs", Tool: "rm", Tier: "TIER_3_DESTRUCTIVE", RequiresOTP: true, Reason: "destructive", RedactedArgs: `{"path":"/tmp"}`},
		},
		sessions: []control.SessionView{
			{SessionID: "sess-1", ClientID: "c1", State: "NORMAL", RiskScore: 10, UntrustedInputIngested: true, MaxSensitivityRead: "INTERNAL"},
		},
		auditEvents: []audit.Event{
			{Timestamp: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), Verdict: "ALLOW", ClientID: "c1", Upstream: "fs", Tool: "read_file", DurationMs: 4},
			{Timestamp: time.Date(2026, 11, 29, 12, 0, 1, 0, time.UTC), Verdict: "DENY", ClientID: "c1", Upstream: "fs", Tool: "rm", DurationMs: 2, Reason: "policy"},
		},
		auditLiveEvents: []audit.Event{
			{Timestamp: time.Date(2026, 11, 29, 12, 0, 2, 0, time.UTC), Verdict: "ALLOW", ClientID: "c1", Upstream: "git", Tool: "status", DurationMs: 1},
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

	// status (text & JSON, plus empty upstreams & arg rejection)
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "status")
	if err != nil || !strings.Contains(out, "Outpost 2.0.0-test") || !strings.Contains(out, "uptime 1m39s") || !strings.Contains(out, "fs") {
		t.Fatalf("status failed: out=%q err=%v", out, err)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "status", "extra"); err == nil {
		t.Fatalf("expected error for unexpected positional argument on status")
	}
	ctrl.mu.Lock()
	ctrl.status.Upstreams = nil
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "status")
	if err != nil || !strings.Contains(out, "No upstreams configured.") {
		t.Fatalf("status empty upstreams failed: out=%q err=%v", out, err)
	}

	// upstream ls & actions
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", "ls")
	if err != nil || !strings.Contains(out, "pid=55") {
		t.Fatalf("upstream ls failed: out=%q err=%v", out, err)
	}
	if _, _, err := runCLI(t, "", "--config", ws.cfgPath, "upstream", "ls", "extra"); err == nil {
		t.Fatalf("expected error for unexpected positional argument on upstream ls")
	}
	ctrl.mu.Lock()
	savedUpstreams := ctrl.upstreams
	ctrl.upstreams = nil
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", "ls")
	if err != nil || !strings.Contains(out, "No upstreams configured.") {
		t.Fatalf("upstream ls empty failed: out=%q err=%v", out, err)
	}
	ctrl.mu.Lock()
	ctrl.upstreams = savedUpstreams
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "upstream", "ls")
	if err != nil || !strings.Contains(out, `"upstreams"`) {
		t.Fatalf("upstream ls --json failed: out=%q err=%v", out, err)
	}
	for _, action := range []string{"start", "stop", "restart"} {
		out, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", action, "fs")
		if err != nil || !strings.Contains(out, action+" OK") {
			t.Fatalf("upstream %s failed: out=%q err=%v", action, out, err)
		}
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "upstream", "restart", "fs")
	if err != nil || !strings.Contains(out, `"action": "restart"`) {
		t.Fatalf("upstream restart --json failed: out=%q err=%v", out, err)
	}

	ctrl.mu.Lock()
	ctrl.upstreamErr = errors.New("unknown upstream")
	ctrl.mu.Unlock()
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "upstream", "start", "missing")
	if err == nil || !strings.Contains(err.Error(), "unknown upstream") {
		t.Fatalf("expected upstream error, got: %v", err)
	}

	// reload
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "reload")
	if err != nil || strings.TrimSpace(out) != "Configuration reloaded." {
		t.Fatalf("reload failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "reload")
	if err != nil || !strings.Contains(out, `"status": "reloaded"`) {
		t.Fatalf("reload --json failed: out=%q err=%v", out, err)
	}
	ctrl.mu.Lock()
	ctrl.reloadErr = errors.New("bad yaml")
	ctrl.mu.Unlock()
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "reload")
	if err == nil || !strings.Contains(err.Error(), "bad yaml") {
		t.Fatalf("expected reload error, got: %v", err)
	}

	// approvals ls, bare approvals, approve, deny
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "approvals", "ls")
	if err != nil || !strings.Contains(out, "[OTP REQUIRED]") {
		t.Fatalf("approvals ls failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "approvals")
	if err != nil || !strings.Contains(out, "[OTP REQUIRED]") {
		t.Fatalf("bare approvals failed: out=%q err=%v", out, err)
	}
	if _, _, err = runCLI(t, "", "--config", ws.cfgPath, "approvals", "ls", "extra"); err == nil {
		t.Fatalf("expected approvals ls with extra arg to fail")
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "approvals", "ls")
	if err != nil || !strings.Contains(out, `"approvals"`) {
		t.Fatalf("approvals ls --json failed: out=%q err=%v", out, err)
	}
	if _, _, err = runCLI(t, "", "--config", ws.cfgPath, "approve", "   "); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected blank approve id to fail, got: %v", err)
	}
	if _, _, err = runCLI(t, "", "--config", ws.cfgPath, "deny", "   "); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected blank deny id to fail, got: %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "approve", "apr-1", "--otp", "654321")
	if err != nil || !strings.Contains(out, `"status": "approved"`) {
		t.Fatalf("approve --json failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "approve", " apr-1 ", "--otp", " 654321 ")
	if err != nil || strings.TrimSpace(out) != "Approved apr-1" {
		t.Fatalf("approve with whitespace failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "deny", "apr-1", "--reason", "too risky")
	if err != nil || !strings.Contains(out, `"status": "denied"`) {
		t.Fatalf("deny --json failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "deny", " apr-1 ", "--reason", " too risky ")
	if err != nil || strings.TrimSpace(out) != "Denied apr-1" {
		t.Fatalf("deny with whitespace failed: out=%q err=%v", out, err)
	}
	ctrl.mu.Lock()
	ctrl.approvals = nil
	ctrl.decideErr = errors.New("approval expired")
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "approvals", "ls")
	if err != nil || strings.TrimSpace(out) != "No pending approvals." {
		t.Fatalf("empty approvals ls failed: out=%q err=%v", out, err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "approve", "apr-1")
	if err == nil || !strings.Contains(err.Error(), "approval expired") {
		t.Fatalf("expected decide error, got: %v", err)
	}

	// session ls & reset
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "ls")
	if err != nil || !strings.Contains(out, "sess-1") {
		t.Fatalf("session ls failed: out=%q err=%v", out, err)
	}
	if _, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "ls", "extra"); err == nil {
		t.Fatalf("expected session ls with extra arg to fail")
	}
	ctrl.mu.Lock()
	ctrl.sessions = []control.SessionView{
		{SessionID: "sess-2", ClientID: "c1", State: "NORMAL", RiskScore: 0},
		{SessionID: "sess-1", ClientID: "c2", State: "NORMAL", RiskScore: 5},
		{SessionID: "sess-1", ClientID: "c1", State: "ELEVATED", RiskScore: 30},
	}
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "ls")
	if err != nil {
		t.Fatalf("sorted session ls failed: %v", err)
	}
	idxC1 := strings.Index(out, "client=c1")
	idxC2 := strings.Index(out, "client=c2")
	idxS2 := strings.Index(out, "sess-2")
	if idxC1 < 0 || idxC2 < 0 || idxS2 < 0 || !(idxC1 < idxC2 && idxC2 < idxS2) {
		t.Fatalf("expected deterministic session ordering (sess-1/c1, sess-1/c2, sess-2), got:\n%s", out)
	}
	if _, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "reset", "   "); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected blank session id to fail, got: %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "reset", " sess-1 ")
	if err != nil || strings.TrimSpace(out) != "Reset session sess-1" {
		t.Fatalf("session reset with whitespace failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "session", "reset", "sess-1")
	if err != nil || !strings.Contains(out, `"status": "reset"`) {
		t.Fatalf("session reset --json failed: out=%q err=%v", out, err)
	}
	ctrl.mu.Lock()
	ctrl.sessions = nil
	ctrl.resetSessErr = errors.New("unknown session")
	ctrl.mu.Unlock()
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "ls")
	if err != nil || strings.TrimSpace(out) != "No active sessions." {
		t.Fatalf("empty session ls text failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "session", "ls")
	if err != nil || !strings.Contains(out, `"sessions": []`) {
		t.Fatalf("empty session ls --json failed: out=%q err=%v", out, err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "session", "reset", "missing")
	if err == nil || !strings.Contains(err.Error(), "unknown session") {
		t.Fatalf("expected session reset error, got: %v", err)
	}

	// audit tail buffered, --json, -f cancel, and invalid -n error
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "audit", "tail", "-n", "2")
	if err != nil || !strings.Contains(out, "fs__read_file") || !strings.Contains(out, "policy") {
		t.Fatalf("audit tail text failed: out=%q err=%v", out, err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "audit", "tail", "-n", "2")
	if err != nil || !strings.Contains(out, `"tool": "read_file"`) {
		t.Fatalf("audit tail --json failed: out=%q err=%v", out, err)
	}
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "audit", "tail", "-n", "-1")
	if err == nil || !strings.Contains(err.Error(), "--lines must be >= 0") {
		t.Fatalf("expected error for negative -n on audit tail, got: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	out, _, err = runCLIContext(t, ctx, "", "--config", ws.cfgPath, "audit", "tail", "-f")
	if err != nil {
		t.Fatalf("audit tail -f cancel expected clean exit, got: %v", err)
	}
	if !strings.Contains(out, "fs__read_file") || !strings.Contains(out, "git__status") {
		t.Fatalf("audit tail -f missed buffered or live event:\n%s", out)
	}
}

func TestTOTPInitCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Initial creation succeeds.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "totp", "init")
	if err != nil {
		t.Fatalf("totp init --json failed: %v", err)
	}
	var resp map[string]string
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal totp init JSON: %v\n%s", err, out)
	}
	if resp["status"] != "initialized" || resp["secret"] == "" || !strings.HasPrefix(resp["otpauth_uri"], "otpauth://totp/") {
		t.Fatalf("unexpected totp init JSON: %+v", resp)
	}
	firstSecret := resp["secret"]

	// 2. Second run without --force refuses overwrite and preserves original secret.
	_, _, err = runCLI(t, "", "--config", ws.cfgPath, "totp", "init")
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected --force overwrite guard error, got: %v", err)
	}
	v, err := secrets.OpenVault(ws.keyPath, ws.vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	stored, err := v.Get(hitl.VaultTOTPKey)
	if err != nil || stored != firstSecret {
		t.Fatalf("expected original TOTP secret %q preserved, got %q (%v)", firstSecret, stored, err)
	}

	// 3. --force overwrites secret in text mode.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "totp", "init", "--force")
	if err != nil {
		t.Fatalf("totp init --force failed: %v", err)
	}
	if !strings.Contains(out, "Stored TOTP secret") {
		t.Fatalf("unexpected totp init text output:\n%s", out)
	}

	// 4. Reject stray positional arguments.
	if _, _, err = runCLI(t, "", "--config", ws.cfgPath, "totp", "init", "extra"); err == nil {
		t.Fatalf("expected totp init with extra arg to fail")
	}
}

func TestServeCommandSocketResolutionAndShutdown(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Omitted --socket binds cfg.Server.AdminSocket.
	cfgSock := newTestSocketPath(t)
	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Server.AdminSocket = cfgSock
	cfg.Server.Listen = "127.0.0.1:0"
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	errCh1 := make(chan error, 1)
	go func() {
		_, _, runErr := runCLIContext(t, ctx1, "", "--config", ws.cfgPath, "serve")
		errCh1 <- runErr
	}()

	deadline := time.Now().Add(3 * time.Second)
	bound := false
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(cfgSock); statErr == nil {
			conn, dErr := net.Dial("unix", cfgSock)
			if dErr == nil {
				_ = conn.Close()
				bound = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel1()
	if runErr := <-errCh1; runErr != nil {
		t.Fatalf("serve failed: %v", runErr)
	}
	if !bound {
		t.Fatalf("serve did not bind cfg.Server.AdminSocket (%s)", cfgSock)
	}

	// 2. Explicit --socket overrides cfg.Server.AdminSocket.
	overrideSock := filepath.Join(filepath.Dir(cfgSock), "override.sock")
	ctx2, cancel2 := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() {
		_, _, runErr := runCLIContext(t, ctx2, "", "--config", ws.cfgPath, "--socket", overrideSock, "serve")
		errCh2 <- runErr
	}()

	deadline = time.Now().Add(3 * time.Second)
	overrideBound := false
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(overrideSock); statErr == nil {
			conn, dErr := net.Dial("unix", overrideSock)
			if dErr == nil {
				_ = conn.Close()
				overrideBound = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel2()
	if runErr := <-errCh2; runErr != nil {
		t.Fatalf("serve with --socket override failed: %v", runErr)
	}
	if !overrideBound {
		t.Fatalf("serve did not bind explicit --socket (%s)", overrideSock)
	}
}
