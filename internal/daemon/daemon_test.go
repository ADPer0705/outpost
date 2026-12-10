package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

func buildTestDaemonConfig(t *testing.T, listen string) (*config.Config, string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod temp dir: %v", err)
	}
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
		"local_docs": {Transport: "stdio", Command: "true", Trust: "trusted", Sensitivity: "confidential", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Enabled: true}},
		"web_srv":    {Transport: "streamable_http", URL: "https://mcp.example.com/mcp", Trust: "untrusted", Sensitivity: "public", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Network: true}},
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
	cfg, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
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
	cfg, cfgPath, sockPath, tok, vaultPath := buildTestDaemonConfig(t, "127.0.0.1:30000")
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
		req.Host = "127.0.0.1:30000"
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
		"local_docs": {Transport: "stdio", Command: "true", Trust: "trusted", Sensitivity: "confidential", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Enabled: false}},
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

func TestDaemonDefaultTransportFactoryStdioHTTPAndSocketFallback(t *testing.T) {
	t.Run("socket_fallback_to_DefaultSocketPath", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
		cfg, cfgPath, _, _, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
		cfg.Server.AdminSocket = ""
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}
		d, err := New("2.0.0-e2e", cfgPath, "", nil)
		if err != nil {
			t.Fatalf("New with empty socketPath & admin_socket: %v", err)
		}
		defer d.supervisor.StopAll()
		defer d.auditLog.Close()

		if want := config.DefaultSocketPath(); d.socketPath != want {
			t.Fatalf("d.socketPath = %q, want %q", d.socketPath, want)
		}
	})

	t.Run("real_stdio_and_streamable_http_with_oauth_and_vault", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}

		// OAuth 2.1 token server validating secret://oauth_client_secret.
		var tokenHits atomic.Int32
		oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenHits.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.Form.Get("client_id") != "outpost-e2e" || r.Form.Get("client_secret") != "oauth_secret_e2e_xyz" {
				http.Error(w, "invalid client", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"oauth_tok_e2e_123","token_type":"Bearer","expires_in":3600}`))
		}))
		defer oauthSrv.Close()

		// Streamable HTTP MCP server checking OAuth header, Mcp-Session-Id, 202 notifications, JSON + SSE.
		var saw202 atomic.Bool
		var sawSessionOnCall atomic.Bool
		httpMCPSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer oauth_tok_e2e_123" {
				http.Error(w, "missing oauth bearer", http.StatusUnauthorized)
				return
			}
			var msg core.JSONRPCMessage
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if msg.IsNotification() {
				saw202.Store(true)
				w.WriteHeader(http.StatusAccepted)
				return
			}
			switch msg.Method {
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "up-http-sess-1")
				w.Header().Set("Content-Type", "application/json")
				res, _ := json.Marshal(map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}})
				resp, _ := json.Marshal(core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: res})
				_, _ = w.Write(resp)
			case "tools/list":
				if r.Header.Get("Mcp-Session-Id") != "up-http-sess-1" {
					http.Error(w, "missing upstream session id", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				res, _ := json.Marshal(map[string]any{
					"tools": []map[string]any{
						{"name": "http_ping", "description": "Ping HTTP upstream", "inputSchema": map[string]any{"type": "object"}},
					},
				})
				resp, _ := json.Marshal(core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: res})
				_, _ = w.Write(resp)
			case "tools/call":
				if r.Header.Get("Mcp-Session-Id") == "up-http-sess-1" {
					sawSessionOnCall.Store(true)
				}
				w.Header().Set("Content-Type", "text/event-stream")
				res, _ := json.Marshal(map[string]any{"content": []map[string]any{{"type": "text", "text": "pong-via-sse"}}})
				resp, _ := json.Marshal(core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: res})
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", resp)
			}
		}))
		defer httpMCPSrv.Close()

		cfg, cfgPath, sockPath, tok, vaultPath := buildTestDaemonConfig(t, "127.0.0.1:30000")
		v, err := secrets.OpenVault(cfg.Secrets.MasterKeyPath, vaultPath)
		if err != nil {
			t.Fatalf("OpenVault: %v", err)
		}
		if err := v.Set("test_vault_env", "vault_secret_e2e_999"); err != nil {
			t.Fatalf("vault.Set env: %v", err)
		}
		if err := v.Set("oauth_client_secret", "oauth_secret_e2e_xyz"); err != nil {
			t.Fatalf("vault.Set oauth: %v", err)
		}

		cfg.Upstreams = map[string]config.UpstreamConfig{
			"stdio_srv": {
				Transport:   "stdio",
				Command:     exe,
				Args:        []string{"__test-mcp-stdio"},
				Env:         map[string]string{"TEST_VAULT_ENV": "secret://test_vault_env"},
				Trust:       "trusted",
				Sensitivity: "internal",
				Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
				Sandbox:     config.SandboxConfig{Enabled: false},
			},
			"http_srv": {
				Transport:     "streamable_http",
				URL:           httpMCPSrv.URL,
				AllowLoopback: true,
				Trust:         "trusted",
				Sensitivity:   "public",
				Lifecycle:     config.LifecycleConfig{Mode: "on_demand"},
				Sandbox:       config.SandboxConfig{Network: true},
				OAuth: &config.OAuthConfig{
					TokenURL:     oauthSrv.URL,
					ClientID:     "outpost-e2e",
					ClientSecret: "secret://oauth_client_secret",
					GrantType:    "client_credentials",
				},
			},
		}
		cfg.Policies = map[string]config.PolicyProfile{
			"p1": {Default: "allow"},
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		d, err := New("2.0.0-e2e", cfgPath, sockPath, nil)
		if err != nil {
			t.Fatalf("New(..., nil): %v", err)
		}
		defer d.supervisor.StopAll()
		defer d.auditLog.Close()

		post := func(sid, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
			req.Host = "127.0.0.1:30000"
			req.Header.Set("Authorization", "Bearer "+tok)
			if sid != "" {
				req.Header.Set("Mcp-Session-Id", sid)
			}
			rec := httptest.NewRecorder()
			d.mcpServer.Handler.ServeHTTP(rec, req)
			return rec
		}

		initRec := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
		if initRec.Code != http.StatusOK {
			t.Fatalf("initialize status=%d body=%s", initRec.Code, initRec.Body.String())
		}
		sid := initRec.Header().Get("Mcp-Session-Id")

		listRec := post(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		if listRec.Code != http.StatusOK ||
			!strings.Contains(listRec.Body.String(), "stdio_srv__echo_env") ||
			!strings.Contains(listRec.Body.String(), "http_srv__http_ping") {
			t.Fatalf("unexpected tools/list: status=%d body=%s", listRec.Code, listRec.Body.String())
		}

		wantHash := sha256.Sum256([]byte("vault_secret_e2e_999"))
		wantPrefix := fmt.Sprintf("%x:hello", wantHash[:6])
		stdioRec := post(sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"stdio_srv__echo_env","arguments":{"msg":"hello"}}}`)
		if stdioRec.Code != http.StatusOK || !strings.Contains(stdioRec.Body.String(), wantPrefix) {
			t.Fatalf("stdio tools/call did not reflect vault-resolved env: status=%d body=%s", stdioRec.Code, stdioRec.Body.String())
		}

		httpRec := post(sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"http_srv__http_ping","arguments":{}}}`)
		if httpRec.Code != http.StatusOK || !strings.Contains(httpRec.Body.String(), "pong-via-sse") {
			t.Fatalf("http tools/call SSE failed: status=%d body=%s", httpRec.Code, httpRec.Body.String())
		}

		notifRec := post(sid, `{"jsonrpc":"2.0","method":"notifications/cancelled"}`)
		if notifRec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 for notification, got %d", notifRec.Code)
		}

		if tokenHits.Load() < 1 || !saw202.Load() || !sawSessionOnCall.Load() {
			t.Fatalf("missing upstream expectations: tokenHits=%d saw202=%v sawSessionOnCall=%v", tokenHits.Load(), saw202.Load(), sawSessionOnCall.Load())
		}
	})
}

func TestDaemonTier3DestructiveTOTPAndReplayRejection(t *testing.T) {
	cfg, cfgPath, sockPath, tok, vaultPath := buildTestDaemonConfig(t, "127.0.0.1:30000")

	totpSecret, err := hitl.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	v, err := secrets.OpenVault(cfg.Secrets.MasterKeyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.Set(hitl.VaultTOTPKey, totpSecret); err != nil {
		t.Fatalf("vault.Set totp: %v", err)
	}

	cfg.Security.HITL.RequireTOTPForDestructive = true
	cfg.Security.HITL.Timeout = "5s"
	cfg.Upstreams = map[string]config.UpstreamConfig{
		"fs": {Transport: "stdio", Command: "true", Trust: "trusted", Sensitivity: "internal", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Enabled: true}},
	}
	cfg.Policies = map[string]config.PolicyProfile{
		"p1": {
			Default: "allow",
			Rules: []config.PolicyRule{
				{Upstream: "fs", Tools: []string{"delete_file"}, Action: "ask"},
			},
		},
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-totp", cfgPath, sockPath, func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return &totpTestUpstream{mockUpstream: newMockUpstream(name)}, nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.supervisor.StopAll()
	defer d.auditLog.Close()

	post := func(sid, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:30000"
		req.Header.Set("Authorization", "Bearer "+tok)
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		rec := httptest.NewRecorder()
		d.mcpServer.Handler.ServeHTTP(rec, req)
		return rec
	}

	sid := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`).Header().Get("Mcp-Session-Id")
	_ = post(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	waitPending := func() control.PendingApprovalView {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if list := d.ListApprovals(); len(list) > 0 {
				return list[0]
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("timed out waiting for pending HITL approval")
		return control.PendingApprovalView{}
	}

	// Call 1: delete_file suspends requiring TOTP.
	call1Done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		call1Done <- post(sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs__delete_file","arguments":{"path":"/tmp/a.txt"}}}`)
	}()
	p1 := waitPending()
	if !p1.RequiresOTP {
		t.Fatalf("expected RequiresOTP=true for TIER_3_DESTRUCTIVE delete_file, got %+v", p1)
	}

	// Empty OTP rejected.
	if err := d.DecideApproval(p1.ID, true, "", "empty"); err == nil {
		t.Fatal("expected empty OTP rejected")
	}

	// Wrong OTP rejected.
	validCode, err := hitl.ComputeCode(totpSecret, time.Now())
	if err != nil {
		t.Fatalf("ComputeCode: %v", err)
	}
	wrongCode := "000000"
	if validCode == wrongCode {
		wrongCode = "111111"
	}
	if err := d.DecideApproval(p1.ID, true, wrongCode, "wrong"); err == nil {
		t.Fatal("expected wrong OTP rejected")
	}

	// Valid OTP approves call 1.
	if err := d.DecideApproval(p1.ID, true, validCode, "valid"); err != nil {
		t.Fatalf("expected valid OTP to approve, got %v", err)
	}
	rec1 := <-call1Done
	if rec1.Code != http.StatusOK || strings.Contains(rec1.Body.String(), `"error"`) {
		t.Fatalf("expected approved delete_file call to succeed, got %d %s", rec1.Code, rec1.Body.String())
	}

	// Call 2: replay of the SAME OTP code must be rejected!
	call2Done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		call2Done <- post(sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fs__delete_file","arguments":{"path":"/tmp/b.txt"}}}`)
	}()
	p2 := waitPending()
	if err := d.DecideApproval(p2.ID, true, validCode, "replay"); err == nil {
		t.Fatal("expected replay of same TOTP code to be rejected")
	}
	if err := d.DecideApproval(p2.ID, false, "", "cleanup deny"); err != nil {
		t.Fatalf("cleanup deny failed: %v", err)
	}
	rec2 := <-call2Done
	if !strings.Contains(rec2.Body.String(), `"error"`) {
		t.Fatalf("expected denied call 2 to return JSON-RPC error, got %s", rec2.Body.String())
	}
}

type totpTestUpstream struct {
	*mockUpstream
}

func (u *totpTestUpstream) Send(_ context.Context, raw json.RawMessage) error {
	var msg core.JSONRPCMessage
	if json.Unmarshal(raw, &msg) != nil || msg.IsNotification() {
		return nil
	}
	var res any
	switch msg.Method {
	case "initialize":
		res = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}}
	case "tools/list":
		res = map[string]any{"tools": []map[string]any{
			{"name": "delete_file", "description": "Delete a file permanently", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		}}
	case "tools/call":
		res = map[string]any{"deleted": true}
	}
	rb, _ := json.Marshal(res)
	frame, _ := json.Marshal(core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: rb})
	u.recv <- frame
	return nil
}

type countingWriteUpstream struct {
	*mockUpstream
	execCount atomic.Int32
}

func (u *countingWriteUpstream) Send(_ context.Context, raw json.RawMessage) error {
	var msg core.JSONRPCMessage
	if json.Unmarshal(raw, &msg) != nil || msg.IsNotification() {
		return nil
	}
	var res any
	switch msg.Method {
	case "initialize":
		res = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}}
	case "tools/list":
		res = map[string]any{"tools": []map[string]any{
			{"name": "write_file", "description": "Write a file", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}}}},
		}}
	case "tools/call":
		n := u.execCount.Add(1)
		res = map[string]any{"exec": n}
	}
	rb, _ := json.Marshal(res)
	frame, _ := json.Marshal(core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: rb})
	u.recv <- frame
	return nil
}

func TestDaemonHTTPMCPEdgeCases(t *testing.T) {
	cfg, cfgPath, sockPath, tok1, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
	tok2 := "op_live_second_client"
	sum2 := sha256.Sum256([]byte(tok2))
	cfg.Server.MaxBodyBytes = 1024
	cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
		ID: "c2", TokenHash: "sha256:" + hex.EncodeToString(sum2[:]), PolicyProfile: "p1",
	})
	cfg.Upstreams = map[string]config.UpstreamConfig{
		"fs": {Transport: "stdio", Command: "true", Trust: "trusted", Sensitivity: "internal", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}, Sandbox: config.SandboxConfig{Enabled: true}},
	}
	cfg.Policies = map[string]config.PolicyProfile{"p1": {Default: "allow"}}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	up := &countingWriteUpstream{mockUpstream: newMockUpstream("fs")}
	d, err := New("2.0.0-edge", cfgPath, sockPath, func(string, map[string]string, map[string]string) (transport.UpstreamTransport, error) {
		return up, nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.supervisor.StopAll()
	defer d.auditLog.Close()

	doReq := func(method, tok, sid, idemKey, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/mcp", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:30000"
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		if idemKey != "" {
			req.Header.Set("X-Idempotency-Key", idemKey)
		}
		rec := httptest.NewRecorder()
		d.mcpServer.Handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /mcp -> 405 Allow: POST
	getRec := doReq(http.MethodGet, "", "", "", "")
	if getRec.Code != http.StatusMethodNotAllowed || getRec.Header().Get("Allow") != "POST" {
		t.Fatalf("GET /mcp = %d Allow=%q, want 405 Allow: POST", getRec.Code, getRec.Header().Get("Allow"))
	}

	// 2. Oversized body -> 413
	bigBody := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("a", 2048) + `"}}`
	if rec := doReq(http.MethodPost, tok1, "", "", bigBody); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", rec.Code)
	}

	// 3. Missing / wrong bearer -> 401
	if rec := doReq(http.MethodPost, "", "", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer = %d, want 401", rec.Code)
	}
	if rec := doReq(http.MethodPost, "wrong_token", "", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bearer = %d, want 401", rec.Code)
	}

	// 4. Cross-client Mcp-Session-Id -> 404
	initRec := doReq(http.MethodPost, tok1, "", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("missing Mcp-Session-Id")
	}
	if rec := doReq(http.MethodPost, tok2, sid, "", `{"jsonrpc":"2.0","id":2,"method":"ping"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-client session = %d, want 404", rec.Code)
	}

	// 5. Notification -> 202
	if rec := doReq(http.MethodPost, tok1, sid, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); rec.Code != http.StatusAccepted {
		t.Fatalf("notification = %d, want 202", rec.Code)
	}

	// 6. require_session_id: true without header -> 400
	d.mu.Lock()
	d.cfg.Server.RequireSessionID = true
	d.mu.Unlock()
	if rec := doReq(http.MethodPost, tok1, "", "", `{"jsonrpc":"2.0","id":3,"method":"ping"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing session with require_session_id=true = %d, want 400", rec.Code)
	}
	d.mu.Lock()
	d.cfg.Server.RequireSessionID = false
	d.mu.Unlock()

	// 7. X-Idempotency-Key on TIER_1_WRITE: executes once, replays on match, rejects mismatch (-32602).
	callA := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fs__write_file","arguments":{"path":"/tmp/idem.txt","content":"v1"}}}`
	recA1 := doReq(http.MethodPost, tok1, sid, "idem-key-1", callA)
	if recA1.Code != http.StatusOK || !strings.Contains(recA1.Body.String(), `"exec":1`) {
		t.Fatalf("first idempotent call unexpected: %d %s", recA1.Code, recA1.Body.String())
	}
	callA2 := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"fs__write_file","arguments":{"path":"/tmp/idem.txt","content":"v1"}}}`
	recA2 := doReq(http.MethodPost, tok1, sid, "idem-key-1", callA2)
	if recA2.Code != http.StatusOK || !strings.Contains(recA2.Body.String(), `"exec":1`) || up.execCount.Load() != 1 {
		t.Fatalf("idempotent replay failed: count=%d status=%d body=%s", up.execCount.Load(), recA2.Code, recA2.Body.String())
	}
	callMismatch := `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"fs__write_file","arguments":{"path":"/tmp/idem.txt","content":"v2"}}}`
	recMis := doReq(http.MethodPost, tok1, sid, "idem-key-1", callMismatch)
	var rpcErr core.JSONRPCMessage
	_ = json.Unmarshal(recMis.Body.Bytes(), &rpcErr)
	if rpcErr.Error == nil || rpcErr.Error.Code != core.ErrCodeInvalidParams || up.execCount.Load() != 1 {
		t.Fatalf("expected -32602 on mismatched idempotency args without upstream exec, got %+v count=%d", rpcErr, up.execCount.Load())
	}
}

func TestDaemonReloadInvalidatesCompilerRegistry(t *testing.T) {
	cfg, cfgPath, sockPath, tok, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
	cfg.Upstreams = map[string]config.UpstreamConfig{
		"local_docs": {
			Transport:   "stdio",
			Command:     "true",
			Trust:       "trusted",
			Sensitivity: "confidential",
			Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
			Sandbox:     config.SandboxConfig{Enabled: true, Network: false},
		},
	}
	cfg.Policies = map[string]config.PolicyProfile{"p1": {Default: "allow"}}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-reload", cfgPath, sockPath, func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return newMockUpstream(name), nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.supervisor.StopAll()
	defer d.auditLog.Close()

	// Before reload: sandbox.network=false -> read_file is NOT an ExfilSink.
	listReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	listReq.Host = "127.0.0.1:30000"
	listReq.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	d.mcpServer.Handler.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list status=%d body=%s", rec.Code, rec.Body.String())
	}
	metaBefore, ok := d.discGuard.LookupTool("local_docs", "read_file")
	if !ok || metaBefore.ExfilSink {
		t.Fatalf("expected read_file compiled with ExfilSink=false before reload, got (%+v, %v)", metaBefore, ok)
	}

	// Flip sandbox.network=true and Reload() -> compiler.Registry must be invalidated so next tools/list flips ExfilSink=true.
	uc := cfg.Upstreams["local_docs"]
	uc.Sandbox.Network = true
	cfg.Upstreams["local_docs"] = uc
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save updated: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, stillCached := d.discGuard.LookupTool("local_docs", "read_file"); stillCached {
		t.Fatal("expected compiler.Registry invalidated immediately on Daemon.Reload()")
	}

	listReq2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	listReq2.Host = "127.0.0.1:30000"
	listReq2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	d.mcpServer.Handler.ServeHTTP(rec2, listReq2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("post-reload tools/list status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	metaAfter, ok := d.discGuard.LookupTool("local_docs", "read_file")
	if !ok || !metaAfter.ExfilSink {
		t.Fatalf("expected read_file recompiled with ExfilSink=true after Reload, got (%+v, %v)", metaAfter, ok)
	}
}

func TestDaemonNewDefaultsEmptyListenAddr(t *testing.T) {
	_, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, "")
	d, err := New("2.0.0-default-listen", cfgPath, sockPath, func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		return newMockUpstream(name), nil
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.supervisor.StopAll()
	defer d.auditLog.Close()

	if d.mcpServer.Addr != config.DefaultListenAddr {
		t.Fatalf("mcpServer.Addr = %q, want %q", d.mcpServer.Addr, config.DefaultListenAddr)
	}
	if st := d.Status(); st.ListenAddr != config.DefaultListenAddr {
		t.Fatalf("Status().ListenAddr = %q, want %q", st.ListenAddr, config.DefaultListenAddr)
	}
}
