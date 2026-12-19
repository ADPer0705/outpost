package ui_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/daemon"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/transport"
	"github.com/ADPer0705/outpost/internal/ui"
)

func apiDo(
	t *testing.T,
	baseURL string,
	cookie *http.Cookie,
	csrf string,
	method, path, body string,
) (int, http.Header, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set(ui.CSRFHeaderName, csrf)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp.StatusCode, resp.Header, raw
}

func setupAdminWorkspace(t *testing.T) (*admin.Service, string, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	rtDir := filepath.Join(root, "rt")
	for _, d := range []string{cfgDir, dataDir, rtDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	cfgPath := filepath.Join(cfgDir, "outpost", "outpost.yaml")
	sockPath := filepath.Join(rtDir, "outpost", "admin.sock")
	if len(sockPath) >= 95 {
		shortDir, err := os.MkdirTemp("", "uis-*")
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(shortDir, 0o700)
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockPath = filepath.Join(shortDir, "a.sock")
	}
	svc := admin.NewService(cfgPath, sockPath, false, "test-ui")
	return svc, cfgPath, sockPath
}

func TestStaticSPAFallbackAndUnknownAPIRoutes(t *testing.T) {
	svc, _, _ := setupAdminWorkspace(t)
	srv, bound := startTestUIServer(t, "127.0.0.1:0", svc)
	baseURL := "http://" + bound
	cookie, csrf := exchangeSession(t, baseURL, srv)

	for _, spaRoute := range []string{"/", "/approvals", "/system", "/audit", "/upstreams", "/access"} {
		code, hdr, body := apiDo(t, baseURL, cookie, csrf, http.MethodGet, spaRoute, "")
		if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "text/html") ||
			!strings.Contains(string(body), "<!doctype html>") {
			t.Fatalf("GET %s: status=%d ct=%q body=%q", spaRoute, code, hdr.Get("Content-Type"), body)
		}
	}

	// Dotfiles & missing assets return 404 (not SPA HTML).
	for _, nf := range []string{"/.keep", "/nested/.secretenv", "/assets/missing.js"} {
		code, _, _ := apiDo(t, baseURL, cookie, csrf, http.MethodGet, nf, "")
		if code != http.StatusNotFound {
			t.Fatalf("GET %s status=%d, want 404", nf, code)
		}
	}

	// Non-GET/HEAD on SPA route returns 405 Method Not Allowed.
	reqPost, _ := http.NewRequest(http.MethodPost, baseURL+"/approvals", nil)
	respPost, err := http.DefaultClient.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /approvals status=%d, want 405", respPost.StatusCode)
	}

	// Unknown /api/* route returns 404 JSON (not SPA HTML).
	code, hdr, body := apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/nope", "")
	if code != http.StatusNotFound || !strings.Contains(hdr.Get("Content-Type"), "application/json") ||
		!strings.Contains(string(body), `"error"`) {
		t.Fatalf("GET /api/nope: status=%d ct=%q body=%s", code, hdr.Get("Content-Type"), body)
	}
}

func TestOfflineModeSecretVaultCRUDDoctorAndModelPull(t *testing.T) {
	svc, cfgPath, _ := setupAdminWorkspace(t)
	svc.PullModelFn = func(_ context.Context, progress func(string, int64, int64)) (detector.Resolved, error) {
		progress("model.safetensors", 50, 100)
		progress("model.safetensors", 100, 100)
		return detector.Resolved{
			Model: detector.PinnedModel(),
			Dir:   "/tmp/model-cache",
		}, nil
	}

	srv, bound := startTestUIServer(t, "127.0.0.1:0", svc)
	baseURL := "http://" + bound
	cookie, csrf := exchangeSession(t, baseURL, srv)

	// 1. Uninitialized overview -> initialized: false.
	code, _, body := apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/overview", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"initialized":false`) {
		t.Fatalf("GET /api/overview uninit: status=%d body=%s", code, body)
	}

	// 2. POST /api/init initializes workspace; second call without force -> 409.
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/init", `{"force":false}`)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"initialized"`) {
		t.Fatalf("POST /api/init: status=%d body=%s", code, body)
	}
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/init", `{"force":false}`)
	if code != http.StatusConflict {
		t.Fatalf("duplicate POST /api/init status=%d, want 409", code)
	}

	// 3. Write-only vault: PUT /api/secrets/my_key then GET /api/secrets NEVER exposes plaintext.
	const secretVal = "my_super_secret_plaintext_value_12345"
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPut, "/api/secrets/my_key", `{"value":"`+secretVal+`"}`)
	if code != http.StatusOK || !strings.Contains(string(body), `"ref":"secret://my_key"`) {
		t.Fatalf("PUT /api/secrets/my_key: status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/secrets", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"my_key"`) || strings.Contains(string(body), secretVal) {
		t.Fatalf("GET /api/secrets failed or leaked plaintext: status=%d body=%s", code, body)
	}
	// Reserved __outpost_* key rejected.
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPut, "/api/secrets/__outpost_bad", `{"value":"abc"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT reserved secret status=%d, want 400", code)
	}

	// 4. TOTP init: explicit empty "" -> 400; omitted defaults to "admin" and hidden from GET /api/secrets.
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/totp/init", `{"account":""}`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST /api/totp/init empty account status=%d, want 400", code)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/totp/init", `{}`)
	if code != http.StatusOK || !strings.Contains(string(body), `"account":"admin"`) {
		t.Fatalf("POST /api/totp/init default: status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/secrets", "")
	if code != http.StatusOK || strings.Contains(string(body), "__outpost_totp_secret") {
		t.Fatalf("__outpost_totp_secret leaked in GET /api/secrets: %s", body)
	}

	// 5. Offline mode: audit stream sets X-Outpost-Stream-Mode: offline, live-only actions return 503.
	code, hdr, _ := apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/audit/stream?lines=10&follow=true", "")
	if code != http.StatusOK || hdr.Get("X-Outpost-Stream-Mode") != "offline" {
		t.Fatalf("offline /api/audit/stream: status=%d mode=%q", code, hdr.Get("X-Outpost-Stream-Mode"))
	}
	for _, liveOnly := range []struct {
		path string
		body string
	}{
		{"/api/reload", `{}`},
		{"/api/upstreams/fs/start", `{}`},
		{"/api/approvals/apr_1/decide", `{"approve":true}`},
		{"/api/sessions/sess_1/reset", `{}`},
	} {
		code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, liveOnly.path, liveOnly.body)
		if code != http.StatusServiceUnavailable {
			t.Fatalf("offline POST %s status=%d, want 503", liveOnly.path, code)
		}
	}

	// 6. Config raw ETag conflict (409) & strict_audit_boot (422) & policies/clients CRUD.
	code, _, cfgRawResp := apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/config", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/config status=%d", code)
	}
	var snap admin.ConfigSnapshot
	_ = json.Unmarshal(cfgRawResp, &snap)
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPut, "/api/config/raw",
		`{"raw_yaml":`+mustJSONString(t, snap.RawYAML)+`,"expected_hash":"`+strings.Repeat("0", 64)+`","no_reload":true}`)
	if code != http.StatusConflict {
		t.Fatalf("PUT /api/config/raw conflict status=%d, want 409", code)
	}
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/upstreams",
		`{"name":"bad_stdio","config":{"transport":"stdio","command":"/bin/true","sandbox":{"enabled":false}},"no_reload":true}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("strict_audit_boot violation status=%d, want 422", code)
	}

	// Policies + rules + check + clients + doctor.
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/policies", `{"name":"ops","default":"deny","no_reload":true}`)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/policies status=%d", code)
	}
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/policies/ops/rules",
		`{"rule":{"upstream":"*","tools":["read_*"],"action":"allow","max_tier":"TIER_0_READ"},"no_reload":true}`)
	if code != http.StatusCreated {
		t.Fatalf("POST rule status=%d", code)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/clients", `{"id":"c1","policy":"ops","no_reload":true}`)
	if code != http.StatusCreated || !strings.Contains(string(body), `"token":"op_live_`) {
		t.Fatalf("POST /api/clients: status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/policies/check",
		`{"client_id":"c1","upstream":"fs","tool":"read_file"}`)
	if code != http.StatusOK || !strings.Contains(string(body), `"allowed":true`) {
		t.Fatalf("POST /api/policies/check: status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/doctor/scan-mcp",
		`{"content":"{\"mcpServers\":{\"raw\":{\"command\":\"npx\"}}}"}`)
	if code != http.StatusOK || !strings.Contains(string(body), preflight.CodeUnproxiedMCPStdio) {
		t.Fatalf("POST /api/doctor/scan-mcp: status=%d body=%s", code, body)
	}

	// 7. Model status & NDJSON pull stream.
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/model", "")
	if code != http.StatusOK || !strings.Contains(string(body), detector.DefaultModel) {
		t.Fatalf("GET /api/model: status=%d body=%s", code, body)
	}
	code, hdr, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/model/pull", `{}`)
	if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "application/x-ndjson") ||
		!strings.Contains(string(body), `"type":"progress"`) ||
		!strings.Contains(string(body), `"type":"done"`) {
		t.Fatalf("POST /api/model/pull: status=%d ct=%q body=%s", code, hdr.Get("Content-Type"), body)
	}
	_ = cfgPath
}

type fakeMCPTransport struct {
	recvCh    chan json.RawMessage
	doneCh    chan error
	closeOnce sync.Once
}

func (f *fakeMCPTransport) Start(context.Context) error     { return nil }
func (f *fakeMCPTransport) Receive() <-chan json.RawMessage { return f.recvCh }
func (f *fakeMCPTransport) Done() <-chan error              { return f.doneCh }
func (f *fakeMCPTransport) PID() int                        { return 4242 }
func (f *fakeMCPTransport) Close() error {
	f.closeOnce.Do(func() {
		close(f.recvCh)
		close(f.doneCh)
	})
	return nil
}
func (f *fakeMCPTransport) Send(_ context.Context, raw json.RawMessage) error {
	var msg core.JSONRPCMessage
	if json.Unmarshal(raw, &msg) != nil || msg.IsNotification() {
		return nil
	}
	var res any
	switch msg.Method {
	case "initialize":
		res = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}}
	case "tools/list":
		res = map[string]any{
			"tools": []map[string]any{
				{"name": "read_file", "description": "Read", "annotations": map[string]any{"readOnlyHint": true}},
				{"name": "delete_db", "description": "Drop table"},
			},
		}
	case "tools/call":
		res = map[string]any{"content": []map[string]any{{"type": "text", "text": "done"}}}
	}
	rb, _ := json.Marshal(res)
	frame, _ := json.Marshal(core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: rb})
	f.recvCh <- frame
	return nil
}

func TestLiveDaemonIntegrationThroughUIAPI(t *testing.T) {
	svc, cfgPath, sockPath := setupAdminWorkspace(t)
	if _, err := svc.Init(false); err != nil {
		t.Fatalf("Init: %v", err)
	}
	totpRes, err := svc.InitTOTP("admin", false, true)
	if err != nil {
		t.Fatalf("InitTOTP: %v", err)
	}
	cl, err := svc.AddClient("agent1", "dev-standard", true)
	if err != nil {
		t.Fatalf("AddClient: %v", err)
	}

	// Configure a stdio upstream (strict_audit_boot=false because mock transport factory is in-process)
	// and HITL "ask" rule + RequireTOTPForDestructive=true.
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Server.AdminSocket = sockPath
	cfg.Security.StrictAuditBoot = false
	cfg.Security.HITL.RequireTOTPForDestructive = true
	cfg.Upstreams["mock"] = config.UpstreamConfig{
		Transport:   "stdio",
		Command:     "/bin/true",
		Trust:       "trusted",
		Sensitivity: "confidential",
		Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
		Sandbox:     config.SandboxConfig{Enabled: false},
	}
	cfg.Policies["dev-standard"] = config.PolicyProfile{
		Default: "allow",
		Rules: []config.PolicyRule{
			{Upstream: "mock", Tools: []string{"delete_db"}, Action: "ask"},
		},
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	factory := func(string, map[string]string, map[string]string) (transport.UpstreamTransport, error) {
		return &fakeMCPTransport{
			recvCh: make(chan json.RawMessage, 16),
			doneCh: make(chan error, 1),
		}, nil
	}
	d, err := daemon.New("2.0.0-e2e-ui", cfgPath, sockPath, factory)
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	d.SetOutput(io.Discard, io.Discard)

	dCtx, dCancel := context.WithCancel(context.Background())
	dDone := make(chan error, 1)
	go func() { dDone <- d.Run(dCtx) }()
	t.Cleanup(func() {
		dCancel()
		<-dDone
	})

	// Wait until daemon control socket & HTTP ingress are listening.
	var listenAddr string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := svc.Status(); err == nil && st.ListenAddr != "" {
			listenAddr = st.ListenAddr
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatal("daemon failed to start within timeout")
	}

	srv, bound := startTestUIServer(t, "127.0.0.1:0", svc)
	baseURL := "http://" + bound
	cookie, csrf := exchangeSession(t, baseURL, srv)

	// 1. Live overview + upstream start/stop.
	code, _, body := apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/overview", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"daemon_online":true`) {
		t.Fatalf("live /api/overview: status=%d body=%s", code, body)
	}
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/upstreams/mock/start", `{}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/upstreams/mock/start status=%d", code)
	}

	// 2. Initialize MCP session + tools/list so tools, TOFU pins, and session exist.
	mcpURL := "http://" + listenAddr + "/mcp"
	postMCP := func(sid, payload string) (string, int, []byte) {
		req, _ := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+cl.Token)
		req.Header.Set("Content-Type", "application/json")
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("MCP %s: %v", payload, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Header.Get("Mcp-Session-Id"), resp.StatusCode, b
	}
	sid, sc, _ := postMCP("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if sc != http.StatusOK || sid == "" {
		t.Fatalf("MCP initialize failed: status=%d sid=%q", sc, sid)
	}
	_, sc, _ = postMCP(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if sc != http.StatusOK {
		t.Fatalf("MCP tools/list failed: status=%d", sc)
	}

	// 3. GET /api/tools + GET /api/tofu + TOFU revoke/approve.
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/tools", "")
	if code != http.StatusOK || !strings.Contains(string(body), `"read_file"`) {
		t.Fatalf("GET /api/tools: status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/tofu/revoke", `{"tool":"mock__read_file"}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/tofu/revoke status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/tofu/approve", `{"tool":"mock__read_file"}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/tofu/approve status=%d body=%s", code, body)
	}

	// 4. Open live NDJSON /api/audit/stream in background.
	streamCtx, streamCancel := context.WithCancel(context.Background())
	defer streamCancel()
	reqStream, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, baseURL+"/api/audit/stream?lines=10&follow=true", nil)
	reqStream.AddCookie(cookie)
	respStream, err := http.DefaultClient.Do(reqStream)
	if err != nil {
		t.Fatalf("GET /api/audit/stream: %v", err)
	}
	defer respStream.Body.Close()
	if respStream.Header.Get("X-Outpost-Stream-Mode") != "live" {
		t.Fatalf("expected X-Outpost-Stream-Mode: live, got %q", respStream.Header.Get("X-Outpost-Stream-Mode"))
	}

	liveEvents := make(chan audit.Event, 16)
	go func() {
		sc := bufio.NewScanner(respStream.Body)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var ev audit.Event
			if json.Unmarshal(line, &ev) == nil {
				liveEvents <- ev
			}
		}
	}()

	// 5. Trigger HITL approval via destructive tool call and approve with TOTP over UI API.
	callDone := make(chan []byte, 1)
	go func() {
		_, _, b := postMCP(sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mock__delete_db","arguments":{}}}`)
		callDone <- b
	}()

	var aprID string
	aprDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(aprDeadline) {
		code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/approvals", "")
		if code == http.StatusOK {
			var resp struct {
				Approvals []struct {
					ID          string `json:"id"`
					RequiresOTP bool   `json:"requires_otp"`
				} `json:"approvals"`
			}
			if json.Unmarshal(body, &resp) == nil && len(resp.Approvals) == 1 {
				aprID = resp.Approvals[0].ID
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if aprID == "" {
		t.Fatal("timed out waiting for pending approval via GET /api/approvals")
	}

	otp, err := hitl.ComputeCode(totpRes.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/approvals/"+aprID+"/decide",
		`{"approve":true,"otp":"`+otp+`","reason":"approved in test"}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/approvals/%s/decide: status=%d body=%s", aprID, code, body)
	}
	callResp := <-callDone
	if !strings.Contains(string(callResp), "done") {
		t.Fatalf("expected approved tool call to complete, got %s", callResp)
	}

	// 6. Session reset & reload & live audit stream verification.
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/sessions", "")
	if code != http.StatusOK || !strings.Contains(string(body), sid) {
		t.Fatalf("GET /api/sessions: status=%d body=%s", code, body)
	}
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/sessions/"+sid+"/reset", `{}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/sessions/%s/reset status=%d", sid, code)
	}
	code, _, _ = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/reload", `{}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/reload status=%d", code)
	}

	select {
	case <-liveEvents:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live audit event on /api/audit/stream")
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertSnakeCaseJSONKeys(t *testing.T, path string, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			for _, r := range k {
				if unicode.IsUpper(r) {
					t.Fatalf("non-snake_case JSON key %q at %s", k, path)
				}
			}
			assertSnakeCaseJSONKeys(t, path+"."+k, child)
		}
	case []any:
		for _, item := range x {
			assertSnakeCaseJSONKeys(t, path+"[]", item)
		}
	}
}

func TestAPIConfigUpstreamsPoliciesSnakeCaseRoundTrip(t *testing.T) {
	svc, _, _ := setupAdminWorkspace(t)
	if _, err := svc.Init(false); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, err := svc.AddClient("snake-client", "dev-standard", true); err != nil {
		t.Fatalf("AddClient: %v", err)
	}

	srv, bound := startTestUIServer(t, "127.0.0.1:0", svc)
	baseURL := "http://" + bound
	cookie, csrf := exchangeSession(t, baseURL, srv)

	// 1. PUT /api/config/settings with snake_case fields persists them and GET /api/config returns snake_case only.
	code, _, body := apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/config", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/config status=%d body=%s", code, body)
	}
	var initCfgMap map[string]any
	if err := json.Unmarshal(body, &initCfgMap); err != nil {
		t.Fatal(err)
	}
	assertSnakeCaseJSONKeys(t, "get_config", initCfgMap)
	cfgJSONBytes, _ := json.Marshal(initCfgMap["config"])
	if strings.Contains(string(cfgJSONBytes), "token_hash") {
		t.Fatalf("GET /api/config config object leaked token_hash: %s", cfgJSONBytes)
	}

	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPut, "/api/config/settings", `{
		"patch": {
			"server": {
				"listen": "127.0.0.1:30000",
				"ui_listen": "127.0.0.1:30009",
				"admin_socket": "/tmp/custom-admin.sock"
			},
			"security": {
				"strict_audit_boot": false,
				"hitl": {
					"timeout": "90s",
					"require_totp_for_destructive": true
				}
			}
		},
		"no_reload": true
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /api/config/settings status=%d body=%s", code, body)
	}

	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/config", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/config after patch status=%d body=%s", code, body)
	}
	if strings.Contains(string(body), `"Server"`) || strings.Contains(string(body), `"UIListen"`) {
		t.Fatalf("GET /api/config exposed PascalCase keys: %s", body)
	}
	var cfgResp map[string]any
	if err := json.Unmarshal(body, &cfgResp); err != nil {
		t.Fatal(err)
	}
	assertSnakeCaseJSONKeys(t, "get_config_after", cfgResp)
	cfgAfterBytes, _ := json.Marshal(cfgResp["config"])
	if strings.Contains(string(cfgAfterBytes), "token_hash") {
		t.Fatalf("GET /api/config config object leaked token_hash: %s", cfgAfterBytes)
	}
	cfgObj := cfgResp["config"].(map[string]any)
	srvObj := cfgObj["server"].(map[string]any)
	secObj := cfgObj["security"].(map[string]any)
	hitlObj := secObj["hitl"].(map[string]any)
	if srvObj["listen"] != "127.0.0.1:30000" ||
		srvObj["ui_listen"] != "127.0.0.1:30009" ||
		srvObj["admin_socket"] != "/tmp/custom-admin.sock" ||
		secObj["strict_audit_boot"] != nil && secObj["strict_audit_boot"] != false ||
		hitlObj["require_totp_for_destructive"] != true {
		t.Fatalf("settings did not persist under expected snake_case keys: server=%+v security=%+v", srvObj, secObj)
	}

	// 2. POST /api/upstreams + GET /api/upstreams round-trips sandbox/tls/oauth snake_case keys.
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/upstreams", `{
		"name": "stdio_snake",
		"config": {
			"transport": "stdio",
			"command": "/usr/bin/true",
			"sandbox": {
				"enabled": true,
				"ro_binds": ["/usr"],
				"rw_binds": ["/tmp/rw"],
				"memory_max_mb": 512
			}
		},
		"no_reload": true
	}`)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/upstreams stdio status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/upstreams", `{
		"name": "http_snake",
		"config": {
			"transport": "streamable_http",
			"url": "https://mcp.example.com/mcp",
			"allow_loopback": true,
			"tls": {
				"ca_file": "/etc/ssl/ca.pem"
			},
			"oauth": {
				"token_url": "https://auth.example.com/token",
				"client_id": "cid",
				"client_secret": "secret://oauth_k"
			}
		},
		"no_reload": true
	}`)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/upstreams http status=%d body=%s", code, body)
	}

	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/upstreams", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/upstreams status=%d body=%s", code, body)
	}
	var upResp map[string]any
	if err := json.Unmarshal(body, &upResp); err != nil {
		t.Fatal(err)
	}
	assertSnakeCaseJSONKeys(t, "get_upstreams", upResp)
	upList := upResp["upstreams"].([]any)
	if len(upList) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(upList))
	}
	httpUp := upList[0].(map[string]any)["config"].(map[string]any)
	stdioUp := upList[1].(map[string]any)["config"].(map[string]any)
	if httpUp["allow_loopback"] != true ||
		httpUp["tls"].(map[string]any)["ca_file"] != "/etc/ssl/ca.pem" ||
		httpUp["oauth"].(map[string]any)["token_url"] != "https://auth.example.com/token" ||
		httpUp["oauth"].(map[string]any)["client_secret"] != "secret://oauth_k" {
		t.Fatalf("http upstream snake_case mismatch: %+v", httpUp)
	}
	stdioSB := stdioUp["sandbox"].(map[string]any)
	if stdioSB["ro_binds"].([]any)[0] != "/usr" ||
		stdioSB["rw_binds"].([]any)[0] != "/tmp/rw" ||
		stdioSB["memory_max_mb"] != float64(512) {
		t.Fatalf("stdio upstream sandbox snake_case mismatch: %+v", stdioSB)
	}

	// 3. POST /api/policies + POST /api/policies/{name}/rules + GET /api/policies round-trips snake_case rules.
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/policies", `{
		"name": "snake-pol",
		"default": "deny",
		"no_reload": true
	}`)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/policies status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodPost, "/api/policies/snake-pol/rules", `{
		"rule": {
			"upstream": "http_snake",
			"tools": ["read_*", "list_*"],
			"action": "allow",
			"max_tier": "TIER_0_READ"
		},
		"no_reload": true
	}`)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/policies/snake-pol/rules status=%d body=%s", code, body)
	}
	code, _, body = apiDo(t, baseURL, cookie, csrf, http.MethodGet, "/api/policies", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/policies status=%d body=%s", code, body)
	}
	var polResp map[string]any
	if err := json.Unmarshal(body, &polResp); err != nil {
		t.Fatal(err)
	}
	assertSnakeCaseJSONKeys(t, "get_policies", polResp)
	var foundSnakePol bool
	for _, item := range polResp["policies"].([]any) {
		p := item.(map[string]any)
		if p["name"] == "snake-pol" {
			foundSnakePol = true
			rules := p["rules"].([]any)
			if len(rules) != 1 {
				t.Fatalf("expected 1 rule, got %+v", rules)
			}
			r0 := rules[0].(map[string]any)
			if r0["upstream"] != "http_snake" ||
				len(r0["tools"].([]any)) != 2 ||
				r0["action"] != "allow" ||
				r0["max_tier"] != "TIER_0_READ" {
				t.Fatalf("rule snake_case mismatch: %+v", r0)
			}
		}
	}
	if !foundSnakePol {
		t.Fatalf("snake-pol missing from GET /api/policies: %s", body)
	}
}
