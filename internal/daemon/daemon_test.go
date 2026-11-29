package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

func buildTestDaemonConfig(t *testing.T, listen string) (*config.Config, string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "outpost.yaml")
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "secrets.enc")
	sockPath := filepath.Join(dir, "admin.sock")

	if err := secrets.GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	v, err := secrets.OpenVault(keyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.InitEmpty(); err != nil {
		t.Fatalf("InitEmpty: %v", err)
	}

	tok := "op_live_unit_daemon"
	sum := sha256.Sum256([]byte(tok))
	cfg := config.DefaultConfig(dir, dir, sockPath)
	cfg.Server.Listen = listen
	cfg.Secrets = config.SecretsConfig{MasterKeyPath: keyPath, VaultPath: vaultPath}
	cfg.Auth = config.AuthConfig{
		Clients: []config.ClientConfig{{ID: "c1", TokenHash: "sha256:" + hex.EncodeToString(sum[:]), PolicyProfile: "p1"}},
	}
	cfg.Upstreams = map[string]config.UpstreamConfig{
		"local_docs": {Transport: "stdio", Trust: "trusted", Sensitivity: "confidential", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Enabled: true}},
		"web_srv":    {Transport: "streamable_http", Trust: "untrusted", Sensitivity: "public", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Network: true}},
	}
	cfg.Policies = map[string]config.PolicyProfile{
		"p1": {
			Default: "allow",
			Rules: []config.PolicyRule{
				{Upstream: "local_docs", Tools: []string{"write_file"}, Action: "ask"},
			},
		},
	}
	cfg.Observability.AuditLog = filepath.Join(dir, "audit.jsonl")
	cfg.Security.TOFU.StorePath = filepath.Join(dir, "tofu.json")
	cfg.Security.AuditSign.Enabled = new(false)
	cfg.Security.RateLimit.RequestsPerSec = 1000
	cfg.Security.RateLimit.Burst = 1000
	cfg.Security.RateLimit.LoopThreshold = 100
	cfg.Security.HITL.Timeout = "2s"

	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	return cfg, cfgPath, sockPath, tok, vaultPath
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestDaemonNewStrictBootAndDisabledTOFU(t *testing.T) {
	cfg, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, "127.0.0.1:8080")
	cfg.Security.StrictAuditBoot = true
	uc := cfg.Upstreams["local_docs"]
	uc.Sandbox.Enabled = false
	cfg.Upstreams["local_docs"] = uc
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	if dBad, err := New("2.0.0-test", cfgPath, sockPath, nil); err == nil || !strings.Contains(err.Error(), "strict_audit_boot") {
		if dBad != nil {
			dBad.supervisor.StopAll()
			_ = dBad.auditLog.Close()
		}
		t.Fatalf("expected strict_audit_boot rejection on unsandboxed stdio, got %v", err)
	}

	// Valid config with TOFU disabled returns clean errors/nil on TOFU controller methods.
	uc.Sandbox.Enabled = true
	cfg.Upstreams["local_docs"] = uc
	cfg.Security.StrictAuditBoot = false
	cfg.Security.TOFU.Enabled = new(false)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	d, err := New("2.0.0-test", cfgPath, "", func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return newMockUpstream(name), nil
	})
	if err != nil {
		t.Fatalf("New with disabled TOFU: %v", err)
	}
	defer d.auditLog.Close()

	if d.ListTOFU() != nil {
		t.Fatalf("expected nil ListTOFU when TOFU disabled")
	}
	if d.ApproveTOFU("x__y") == nil || d.RevokeTOFU("x__y") == nil || d.ResetTOFU("x") == nil {
		t.Fatal("expected TOFU operations to fail when disabled")
	}
}

func TestDaemonRunLifecycleAndListenErrorCleanup(t *testing.T) {
	addr := freeTCPAddr(t)
	_, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, addr)

	d, err := New("2.0.0-run", cfgPath, sockPath, func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return newMockUpstream(name), nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- d.Run(ctx)
	}()

	// Poll control socket until ready.
	client := control.NewClient(sockPath)
	var st *control.DaemonStatus
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, err = client.Status()
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("control Status never became ready: %v", err)
	}
	if st == nil || st.Version != "2.0.0-run" || st.SocketPath != sockPath {
		t.Fatalf("unexpected Status: %+v", st)
	}

	// Verify HTTP ingress /healthz responds 200 OK.
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		cancel()
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("/healthz status = %d", resp.StatusCode)
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("Daemon.Run graceful shutdown error: %v", err)
	}
	if _, statErr := os.Stat(sockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected control socket removed after Run exit, statErr=%v", statErr)
	}

	// Second check: listen failure must clean up control socket & resources instead of leaking.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("busy Listen: %v", err)
	}
	defer busyLn.Close()

	_, cfgPath2, sockPath2, _, _ := buildTestDaemonConfig(t, busyLn.Addr().String())
	d2, err := New("2.0.0-fail", cfgPath2, sockPath2, func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return newMockUpstream(name), nil
	})
	if err != nil {
		t.Fatalf("New d2: %v", err)
	}
	if err := d2.Run(context.Background()); err == nil {
		t.Fatal("expected Daemon.Run error when listen port is already bound")
	}
	if _, statErr := os.Stat(sockPath2); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected control socket removed after HTTP bind failure, statErr=%v", statErr)
	}
}

func TestDaemonControllerReloadTOFUApprovalAndSession(t *testing.T) {
	cfg, cfgPath, sockPath, tok, vaultPath := buildTestDaemonConfig(t, "127.0.0.1:8080")
	cfg.Security.StrictAuditBoot = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-ctrl", cfgPath, sockPath, func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return newMockUpstream(name), nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.supervisor.StopAll()
	defer d.auditLog.Close()

	events, ch, unsub := d.SubscribeAudit(10)
	defer unsub()
	if ch == nil || events == nil {
		// events may be empty initially; ch must be non-nil
		if ch == nil {
			t.Fatal("SubscribeAudit returned nil channel")
		}
	}

	if err := d.StartUpstream(context.Background(), "local_docs"); err != nil {
		t.Fatalf("StartUpstream: %v", err)
	}
	if err := d.RestartUpstream(context.Background(), "local_docs"); err != nil {
		t.Fatalf("RestartUpstream: %v", err)
	}
	if err := d.StopUpstream("local_docs"); err != nil {
		t.Fatalf("StopUpstream: %v", err)
	}
	if ups := d.Upstreams(); len(ups) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(ups))
	}

	post := func(sid, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Authorization", "Bearer "+tok)
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		rec := httptest.NewRecorder()
		d.mcpServer.Handler.ServeHTTP(rec, req)
		return rec
	}

	initRec := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("missing Mcp-Session-Id")
	}

	// tools/list pins tools and records TOFU pins.
	_ = post(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if pins := d.ListTOFU(); len(pins) == 0 {
		t.Fatal("expected TOFU pins populated after tools/list")
	}
	if err := d.RevokeTOFU("local_docs__read_file"); err != nil {
		t.Fatalf("RevokeTOFU: %v", err)
	}
	if err := d.ApproveTOFU("local_docs__read_file"); err != nil {
		t.Fatalf("ApproveTOFU: %v", err)
	}

	// Execute a confidential read and untrusted read to populate session + taint state.
	_ = post(sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"local_docs__read_file","arguments":{"path":"/srv/secret.txt"}}}`)
	_ = post(sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"web_srv__fetch_page","arguments":{"url":"https://example.com"}}}`)

	if sess := d.ListSessions(); len(sess) != 1 {
		t.Fatalf("expected 1 active session, got %+v", sess)
	}
	if err := d.ResetSession("does-not-exist"); err == nil {
		t.Fatal("expected ResetSession error for missing session")
	}
	if err := d.ResetSession(sid); err != nil {
		t.Fatalf("ResetSession: %v", err)
	}
	if sess := d.ListSessions(); len(sess) != 0 {
		t.Fatalf("expected 0 sessions after ResetSession, got %+v", sess)
	}

	// HITL "ask" rule suspends write_file and resolves via DecideApproval.
	callDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		callDone <- post(sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"local_docs__write_file","arguments":{"path":"/tmp/ok.txt","content":"hi"}}}`)
	}()
	var pending []control.PendingApprovalView
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		pending = d.ListApprovals()
		if len(pending) > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending approval, got %+v", pending)
	}
	if err := d.DecideApproval(pending[0].ID, true, "", "approved by unit test"); err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	writeResp := <-callDone
	if writeResp.Code != http.StatusOK || strings.Contains(writeResp.Body.String(), `"error"`) {
		t.Fatalf("expected approved HITL call to succeed, got %d %s", writeResp.Code, writeResp.Body.String())
	}

	if err := d.ResetTOFU("local_docs"); err != nil {
		t.Fatalf("ResetTOFU: %v", err)
	}

	// Reload picks up new vault secret for DLP and rejects StrictAuditBoot violation.
	v, err := secrets.OpenVault(cfg.Secrets.MasterKeyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.Set("reloaded_token", "reloaded_secret_987654"); err != nil {
		t.Fatalf("vault Set: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if red := d.dlpRedactor.RedactText("leak reloaded_secret_987654 here"); red == "leak reloaded_secret_987654 here" || strings.Contains(red, "reloaded_secret_987654") {
		t.Fatalf("expected reloaded vault secret to be redacted by DLP, got %q", red)
	}

	// Concurrent reloads remain race-free.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = d.Reload()
		}()
	}
	wg.Wait()

	// StrictAuditBoot violation during Reload must fail cleanly without corrupting active config.
	badCfg := *cfg
	badCfg.Upstreams = map[string]config.UpstreamConfig{
		"local_docs": {Transport: "stdio", Trust: "trusted", Sensitivity: "confidential", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Enabled: false}},
		"web_srv":    cfg.Upstreams["web_srv"],
	}
	if err := config.Save(cfgPath, &badCfg); err != nil {
		t.Fatalf("Save badCfg: %v", err)
	}
	if err := d.Reload(); err == nil || !strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf("expected Reload to reject strict_audit_boot violation, got %v", err)
	}
	d.mu.RLock()
	stillSandboxed := d.cfg.Upstreams["local_docs"].Sandbox.Enabled
	d.mu.RUnlock()
	if !stillSandboxed {
		t.Fatal("expected failed Reload to preserve prior local_docs sandbox configuration")
	}
}
