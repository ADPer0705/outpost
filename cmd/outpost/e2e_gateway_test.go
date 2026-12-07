package main_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestTier1_Gateway_HealthzAndInitializeSession(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")

	// 1. GET /healthz without Authorization header
	hz := cli.DoRaw(t, http.MethodGet, "/healthz", nil, nil)
	if hz.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", hz.StatusCode)
	}
	if ct := hz.Headers.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("GET /healthz Content-Type = %q, want application/json", ct)
	}
	if strings.TrimSpace(string(hz.Body)) != `{"ok":true}` {
		t.Fatalf("GET /healthz body = %q, want {\"ok\":true}", string(hz.Body))
	}

	// 2. POST /mcp initialize with Bearer + Traceparent
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	parentSpan := "00f067aa0ba902b7"
	hdrs := http.Header{"Traceparent": []string{"00-" + traceID + "-" + parentSpan + "-01"}}
	msg, sid := cli.Initialize(t, 1, hdrs)

	if matched, _ := regexp.MatchString(`^[0-9a-f]{32}$`, sid); !matched {
		t.Fatalf("Mcp-Session-Id = %q, want 32 hex chars", sid)
	}

	// Re-send initialize with explicit header check via Call
	msg2, respHdrs, status := cli.Call(t, 2, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "e2e", "version": "1"},
	}, hdrs)
	if status != http.StatusOK || msg2.Error != nil {
		t.Fatalf("initialize 2 failed: status=%d err=%+v", status, msg2.Error)
	}
	tp := respHdrs.Get("Traceparent")
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || parts[0] != "00" || parts[1] != traceID || len(parts[2]) != 16 || parts[2] == parentSpan || parts[3] != "01" {
		t.Fatalf("Traceparent = %q, want 00-%s-<new16hex>-01", tp, traceID)
	}

	var initRes struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(msg.Result, &initRes); err != nil {
		t.Fatalf("unmarshal initialize result: %v", err)
	}
	if initRes.ProtocolVersion != "2024-11-05" {
		t.Fatalf("protocolVersion = %q, want 2024-11-05", initRes.ProtocolVersion)
	}
	if initRes.ServerInfo.Name != "outpost" || initRes.ServerInfo.Version != e2eVersion {
		t.Fatalf("serverInfo = %+v, want name=outpost version=%s", initRes.ServerInfo, e2eVersion)
	}
	_ = rd
}

func TestTier1_Gateway_PingAndNotifications202(t *testing.T) {
	recFile := filepath.Join(t.TempDir(), "upstream-record.ndjson")
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", map[string]string{
		"MOCK_MCP_RECORD_FILE": recFile,
	}, func(u *config.UpstreamConfig) {
		u.Lifecycle.Mode = "eager"
	}))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	// Ensure upstream has finished MCP initialize so record file is settled before testing notifications.
	_, _ = cli.ToolsList(t, 2)

	// 1. Ping
	pingMsg := cli.Ping(t, "ping-1")
	if string(pingMsg.ID) != `"ping-1"` {
		t.Fatalf("ping ID = %s, want \"ping-1\"", string(pingMsg.ID))
	}
	if strings.TrimSpace(string(pingMsg.Result)) != "{}" {
		t.Fatalf("ping result = %s, want {}", string(pingMsg.Result))
	}

	// 2. notifications/initialized (no id) -> 202 Accepted, NOT forwarded to upstream
	_, status1 := cli.Notify(t, "notifications/initialized", nil)
	if status1 != http.StatusAccepted {
		t.Fatalf("notifications/initialized status = %d, want 202", status1)
	}

	// 3. notifications/cancelled (id: null) -> 202 Accepted, NOT broadcast to upstream (client-scoped cancellation is dropped)
	rawCancel := []byte(`{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled","params":{"requestId":99}}`)
	resp2 := cli.CallRawJSON(t, rawCancel)
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/cancelled status = %d, want 202", resp2.StatusCode)
	}
	if len(resp2.Body) != 0 {
		t.Fatalf("notifications/cancelled body = %q, want empty", string(resp2.Body))
	}

	// 4. notifications/progress (id: null) -> 202 Accepted, IS broadcast to healthy upstream
	rawProgress := []byte(`{"jsonrpc":"2.0","id":null,"method":"notifications/progress","params":{"progressToken":"tok-1","progress":50}}`)
	resp3 := cli.CallRawJSON(t, rawProgress)
	if resp3.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/progress status = %d, want 202", resp3.StatusCode)
	}
	if len(resp3.Body) != 0 {
		t.Fatalf("notifications/progress body = %q, want empty", string(resp3.Body))
	}

	WaitUntil(t, 2*time.Second, "notifications/progress recorded by upstream", func() bool {
		b, err := os.ReadFile(recFile)
		return err == nil && strings.Contains(string(b), "notifications/progress")
	})

	recData, err := os.ReadFile(recFile)
	if err != nil {
		t.Fatalf("read record file: %v", err)
	}
	if strings.Contains(string(recData), `"notifications/cancelled"`) {
		t.Fatalf("client notifications/cancelled should be dropped, not broadcast upstream:\n%s", string(recData))
	}
	// Note: multiplexer sends notifications/initialized once during its own upstream handshake,
	// so verify client's notifications/initialized did not produce a second one.
	if strings.Count(string(recData), `"notifications/initialized"`) > 1 {
		t.Fatalf("client notifications/initialized was forwarded to upstream:\n%s", string(recData))
	}
}

func TestTier1_Gateway_MultiplexToolsListNamespacing(t *testing.T) {
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{
			{
				Name:        "web_search",
				Description: "Search the web",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`),
			},
		},
	})

	alphaTools, _ := json.Marshal([]MCPToolInfo{
		{Name: "read_file", Description: "Read file", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "echo", Description: "Echo text", InputSchema: json.RawMessage(`{"type":"object","properties":{"note":{"type":"string"}}}`)},
	})

	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", map[string]string{
			"MOCK_MCP_TOOLS_JSON": string(alphaTools),
		}),
		WithUpstream("beta", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           httpSrv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	tools, _ := cli.ToolsList(t, 2)
	if len(tools) != 3 {
		t.Fatalf("got %d tools, want 3: %+v", len(tools), tools)
	}
	wantNames := []string{"alpha__echo", "alpha__read_file", "beta__web_search"}
	for i, w := range wantNames {
		if tools[i].Name != w {
			t.Fatalf("tools[%d].Name = %q, want %q", i, tools[i].Name, w)
		}
	}
	if tools[0].Description != "Echo text" || tools[2].Description != "Search the web" {
		t.Fatalf("unexpected tool descriptions: %+v", tools)
	}
}

func TestTier1_Gateway_ToolsCallRoutingAndUnprefixing(t *testing.T) {
	var seenTool string
	var seenAuth string
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{
			{Name: "fetch", Description: "Fetch item", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)},
		},
		OnToolsCall: func(name string, args map[string]any) (any, *core.JSONRPCError) {
			seenTool = name
			return map[string]any{
				"content": []map[string]any{{"type": "text", "text": "fetched:" + name}},
			}, nil
		},
	})

	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "echo", nil),
		WithUpstream("beta", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           httpSrv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	msg1, _, st1 := cli.ToolsCall(t, 42, "alpha__echo", map[string]any{"note": "hello"})
	if st1 != http.StatusOK || msg1.Error != nil {
		t.Fatalf("alpha__echo failed: status=%d err=%+v", st1, msg1.Error)
	}
	if string(msg1.ID) != "42" {
		t.Fatalf("alpha__echo id = %s, want 42", string(msg1.ID))
	}
	var res1 struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(msg1.Result, &res1); err != nil || len(res1.Content) == 0 || !strings.Contains(res1.Content[0].Text, `"tool":"echo"`) {
		t.Fatalf("alpha__echo did not unprefix tool name: %s", string(msg1.Result))
	}

	msg2, _, st2 := cli.ToolsCall(t, "str-1", "beta__fetch", map[string]any{"id": "123"})
	if st2 != http.StatusOK || msg2.Error != nil {
		t.Fatalf("beta__fetch failed: status=%d err=%+v", st2, msg2.Error)
	}
	if string(msg2.ID) != `"str-1"` {
		t.Fatalf("beta__fetch id = %s, want \"str-1\"", string(msg2.ID))
	}
	if seenTool != "fetch" {
		t.Fatalf("HTTP upstream received tool name %q, want \"fetch\"", seenTool)
	}
	seenAuth = httpSrv.LastAuthHeader()
	if strings.Contains(seenAuth, "op_live_") {
		t.Fatalf("client bearer token leaked to upstream Authorization header: %q", seenAuth)
	}
}

func TestTier1_Gateway_TraceparentPropagationAndAudit(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	wantTrace := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	wantSpan := "bbbbbbbbbbbbbbbb"
	msg1, hdr1, st1 := cli.ToolsCall(t, 10, "alpha__echo", map[string]any{"note": "t1"},
		http.Header{"Traceparent": []string{"00-" + wantTrace + "-" + wantSpan + "-01"}},
	)
	if st1 != http.StatusOK || msg1.Error != nil {
		t.Fatalf("call 1 failed: status=%d err=%+v", st1, msg1.Error)
	}
	tp1 := hdr1.Get("Traceparent")
	p1 := strings.Split(tp1, "-")
	if len(p1) != 4 || p1[1] != wantTrace || len(p1[2]) != 16 || p1[2] == wantSpan {
		t.Fatalf("call 1 Traceparent = %q, want trace=%s with new span", tp1, wantTrace)
	}

	msg2, hdr2, st2 := cli.ToolsCall(t, 11, "alpha__echo", map[string]any{"note": "t2"})
	if st2 != http.StatusOK || msg2.Error != nil {
		t.Fatalf("call 2 failed: status=%d err=%+v", st2, msg2.Error)
	}
	tp2 := hdr2.Get("Traceparent")
	if matched, _ := regexp.MatchString(`^00-[0-9a-f]{32}-[0-9a-f]{16}-01$`, tp2); !matched {
		t.Fatalf("call 2 minted invalid Traceparent %q", tp2)
	}

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}

	events := ReadAuditEvents(t, env.AuditLogPath)
	if len(events) < 2 {
		t.Fatalf("expected >=2 audit events, got %d", len(events))
	}
	foundTrace := false
	for _, ev := range events {
		if ev.TraceID == wantTrace {
			foundTrace = true
		}
		if ev.TraceID == "" || ev.SpanID == "" {
			t.Fatalf("audit event missing trace/span ID: %+v", ev)
		}
	}
	if !foundTrace {
		t.Fatalf("audit log did not record trace_id %s", wantTrace)
	}

	pub, err := audit.LoadPublicKey(env.AuditPubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	verified, err := audit.VerifyChain(env.AuditLogPath, pub)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if verified < 2 {
		t.Fatalf("verified %d events, want >=2", verified)
	}
}

func TestTier1_Gateway_UpstreamServerInitiatedRPCRejected(t *testing.T) {
	recFile := filepath.Join(t.TempDir(), "spoof-record.ndjson")
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "spoof_rpc", map[string]string{
		"MOCK_MCP_RECORD_FILE": recFile,
	}))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, "call-spoof", "alpha__echo", map[string]any{"note": "hi"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}
	if string(msg.ID) != `"call-spoof"` || msg.Method != "" {
		t.Fatalf("unexpected gateway response: %+v", msg)
	}
	var spoofRes struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(msg.Result, &spoofRes); err != nil || len(spoofRes.Content) == 0 || !strings.Contains(spoofRes.Content[0].Text, `"server_rpc_rejected":true`) {
		t.Fatalf("mock upstream did not observe -32015 rejection: %s", string(msg.Result))
	}

	recBytes, err := os.ReadFile(recFile)
	if err != nil {
		t.Fatalf("read record file: %v", err)
	}
	if !strings.Contains(string(recBytes), `-32015`) || !strings.Contains(string(recBytes), `9001`) {
		t.Fatalf("record file missing -32015 response to id 9001:\n%s", string(recBytes))
	}

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
	events := ReadAuditEvents(t, env.AuditLogPath)
	foundDeny := false
	for _, ev := range events {
		if ev.Verdict == "DENY" && ev.ClientID == "upstream:alpha" && ev.Method == "sampling/createMessage" {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatalf("missing DENY audit event for upstream:alpha sampling/createMessage: %+v", events)
	}
}

func TestTier1_Gateway_GetMCPMethodNotAllowed(t *testing.T) {
	env := NewE2EEnv(t)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")

	respOK := cli.DoRaw(t, http.MethodGet, "/mcp", nil, nil)
	if respOK.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status = %d, want 405", respOK.StatusCode)
	}
	if allow := respOK.Headers.Get("Allow"); allow != "POST" {
		t.Fatalf("GET /mcp Allow = %q, want POST", allow)
	}

	cli.Host = "evil.example"
	respEvil := cli.DoRaw(t, http.MethodGet, "/mcp", nil, nil)
	if respEvil.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /mcp evil Host status = %d, want 403", respEvil.StatusCode)
	}
}

func TestTier2_Gateway_HostAndOriginBoundaries(t *testing.T) {
	env := NewE2EEnv(t, WithConfigMutator(func(c *config.Config) {
		c.Server.AllowedHosts = []string{"proxy.local:8080"}
		c.Server.AllowedOrigins = []string{"https://app.example"}
	}))
	_ = env.StartDaemon(t)

	pingBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	tok := env.Clients["default"].Token

	cases := []struct {
		name       string
		host       string
		origins    []string
		wantStatus int
	}{
		{name: "empty_host", host: "", wantStatus: http.StatusForbidden},
		{name: "evil_host", host: "evil.com:8080", wantStatus: http.StatusForbidden},
		{name: "wrong_port_localhost", host: "localhost:9999", wantStatus: http.StatusForbidden},
		{name: "allowed_host_case_insensitive", host: "PROXY.LOCAL:8080", wantStatus: http.StatusOK},
		{name: "evil_origin", host: "proxy.local:8080", origins: []string{"https://evil.example"}, wantStatus: http.StatusForbidden},
		{name: "multi_value_origin_one_evil", host: "proxy.local:8080", origins: []string{"https://app.example", "https://evil.example"}, wantStatus: http.StatusForbidden},
		{name: "allowed_origin_case_insensitive", host: "proxy.local:8080", origins: []string{"HTTPS://APP.EXAMPLE"}, wantStatus: http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli := env.NewMCPClient("default")
			cli.Host = tc.host
			hdrs := http.Header{
				"Content-Type":  []string{"application/json"},
				"Authorization": []string{"Bearer " + tok},
			}
			if tc.host == "" {
				// Send raw HTTP/1.0 request with no Host header since net/http populates Host from URL.
				conn, err := net.DialTimeout("tcp", env.ListenAddr, 2*time.Second)
				if err != nil {
					t.Fatalf("dial %s: %v", env.ListenAddr, err)
				}
				defer conn.Close()
				rawReq := fmt.Sprintf("POST /mcp HTTP/1.0\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s",
					tok, len(pingBody), string(pingBody))
				if _, err := conn.Write([]byte(rawReq)); err != nil {
					t.Fatalf("write raw HTTP: %v", err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatalf("ReadResponse: %v", err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != tc.wantStatus {
					t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
				}
				return
			}
			for _, o := range tc.origins {
				hdrs.Add("Origin", o)
			}
			resp := cli.DoRaw(t, http.MethodPost, "/mcp", hdrs, pingBody)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", resp.StatusCode, tc.wantStatus, string(resp.Body))
			}
			if tc.wantStatus == http.StatusForbidden {
				msg := resp.DecodeJSONRPC(t)
				if msg.Error == nil || msg.Error.Code != core.ErrCodeAuthOrPolicy {
					t.Fatalf("error = %+v, want code %d", msg.Error, core.ErrCodeAuthOrPolicy)
				}
			}
		})
	}
}

func TestTier2_Gateway_BearerAuthBoundaries(t *testing.T) {
	env := NewE2EEnv(t, WithClient("c1", "dev-standard"))
	_ = env.StartDaemon(t)

	pingBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	c1Tok := env.Clients["c1"].Token

	cases := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{name: "missing_auth", authHeader: "", wantStatus: http.StatusUnauthorized},
		{name: "wrong_scheme", authHeader: "Basic " + c1Tok, wantStatus: http.StatusUnauthorized},
		{name: "lowercase_bearer", authHeader: "bearer " + c1Tok, wantStatus: http.StatusOK},
		{name: "empty_token", authHeader: "Bearer ", wantStatus: http.StatusUnauthorized},
		{name: "wrong_token", authHeader: "Bearer op_live_wrong", wantStatus: http.StatusUnauthorized},
		{name: "valid_c1", authHeader: "Bearer " + c1Tok, wantStatus: http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli := env.NewMCPClient("c1")
			hdrs := http.Header{"Content-Type": []string{"application/json"}}
			if tc.authHeader != "" {
				hdrs.Set("Authorization", tc.authHeader)
			}
			resp := cli.DoRaw(t, http.MethodPost, "/mcp", hdrs, pingBody)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if tc.wantStatus == http.StatusUnauthorized {
				if www := resp.Headers.Get("WWW-Authenticate"); www != `Bearer realm="outpost"` {
					t.Fatalf("WWW-Authenticate = %q, want Bearer realm=\"outpost\"", www)
				}
				msg := resp.DecodeJSONRPC(t)
				if string(msg.ID) != "null" || msg.Error == nil || msg.Error.Code != core.ErrCodeAuthOrPolicy {
					t.Fatalf("unexpected 401 JSON-RPC payload: %+v", msg)
				}
			}
		})
	}
}

func TestTier2_Gateway_BodySizeCeilingBoundaries(t *testing.T) {
	env := NewE2EEnv(t, WithConfigMutator(func(c *config.Config) {
		c.Server.MaxBodyBytes = 512
	}))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")

	prefix := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"`
	suffix := `"}}`
	exactPad := strings.Repeat("x", 512-len(prefix)-len(suffix))
	body512 := []byte(prefix + exactPad + suffix)
	if len(body512) != 512 {
		t.Fatalf("test setup bug: len(body512)=%d", len(body512))
	}
	resp512 := cli.CallRawJSON(t, body512)
	if resp512.StatusCode != http.StatusOK {
		t.Fatalf("512-byte body status = %d, want 200 (body=%s)", resp512.StatusCode, string(resp512.Body))
	}

	body513 := []byte(prefix + exactPad + "y" + suffix)
	if len(body513) != 513 {
		t.Fatalf("test setup bug: len(body513)=%d", len(body513))
	}
	resp513 := cli.CallRawJSON(t, body513)
	if resp513.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("513-byte body status = %d, want 413", resp513.StatusCode)
	}
	msg := resp513.DecodeJSONRPC(t)
	if msg.Error == nil || msg.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("413 error = %+v, want code %d", msg.Error, core.ErrCodeInvalidRequest)
	}
}

func TestTier2_Gateway_StrictJSONRPCBoundaries(t *testing.T) {
	env := NewE2EEnv(t)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")

	cases := []struct {
		name       string
		raw        string
		wantStatus int
		wantCode   int
		wantID     string
	}{
		{name: "empty_body", raw: "", wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "batch_array", raw: `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "non_object_string", raw: `"hello"`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeParse, wantID: "null"},
		{name: "malformed_json", raw: `{bad`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeParse, wantID: "null"},
		{name: "jsonrpc_1_0", raw: `{"jsonrpc":"1.0","id":1,"method":"ping"}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "1"},
		{name: "float_id", raw: `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "exponent_id", raw: `{"jsonrpc":"2.0","id":1e2,"method":"ping"}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "bool_id", raw: `{"jsonrpc":"2.0","id":true,"method":"ping"}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "object_id", raw: `{"jsonrpc":"2.0","id":{},"method":"ping"}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "array_id", raw: `{"jsonrpc":"2.0","id":[],"method":"ping"}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "whitespace_method", raw: `{"jsonrpc":"2.0","id":77,"method":"  "}`, wantStatus: http.StatusBadRequest, wantCode: core.ErrCodeInvalidRequest, wantID: "77"},
		{name: "unsupported_method", raw: `{"jsonrpc":"2.0","id":88,"method":"resources/list"}`, wantStatus: http.StatusOK, wantCode: core.ErrCodeMethodNotFound, wantID: "88"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := cli.CallRawJSON(t, []byte(tc.raw))
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", resp.StatusCode, tc.wantStatus, string(resp.Body))
			}
			msg := resp.DecodeJSONRPC(t)
			if msg.Error == nil || msg.Error.Code != tc.wantCode {
				t.Fatalf("error = %+v, want code %d", msg.Error, tc.wantCode)
			}
			if tc.wantID != "" && string(msg.ID) != tc.wantID {
				t.Fatalf("id = %s, want %s", string(msg.ID), tc.wantID)
			}
		})
	}
}

func TestTier2_Gateway_McpMethodHeaderBoundaries(t *testing.T) {
	env := NewE2EEnv(t)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")

	ping := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)

	respOK := cli.CallRawJSON(t, ping, http.Header{"Mcp-Method": []string{"ping"}})
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("matching Mcp-Method status = %d, want 200", respOK.StatusCode)
	}

	respMismatch := cli.CallRawJSON(t, ping, http.Header{"Mcp-Method": []string{"tools/call"}})
	if respMismatch.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatching Mcp-Method status = %d, want 400", respMismatch.StatusCode)
	}
	if msg := respMismatch.DecodeJSONRPC(t); msg.Error == nil || msg.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("mismatching error = %+v, want -32600", msg.Error)
	}

	respSmuggled := cli.CallRawJSON(t, ping, http.Header{"Mcp-Method": []string{"ping", "tools/list"}})
	if respSmuggled.StatusCode != http.StatusBadRequest {
		t.Fatalf("smuggled Mcp-Method status = %d, want 400", respSmuggled.StatusCode)
	}
	if msg := respSmuggled.DecodeJSONRPC(t); msg.Error == nil || msg.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("smuggled error = %+v, want -32600", msg.Error)
	}
}

func TestTier2_Gateway_SessionIDLifecycleAndBoundaries(t *testing.T) {
	// Daemon 1: require_session_id: false
	env1 := NewE2EEnv(t,
		WithClient("c1", "dev-standard"),
		WithClient("c2", "dev-standard"),
		WithConfigMutator(func(c *config.Config) {
			c.Server.RequireSessionID = false
		}),
	)
	_ = env1.StartDaemon(t)
	cli1 := env1.NewMCPClient("c1")
	cli2 := env1.NewMCPClient("c2")

	// (a) c1 initializes -> sid1
	_, sid1 := cli1.Initialize(t, 1)

	// (b) c2 sends c1's Mcp-Session-Id -> 404 -32001
	cli2.SessionID = sid1
	msgHijack, _, stHijack := cli2.Call(t, 2, "ping", nil)
	if stHijack != http.StatusNotFound || msgHijack.Error == nil || msgHijack.Error.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("cross-client hijack = (status=%d, err=%+v), want 404/-32001", stHijack, msgHijack.Error)
	}

	// (c) unknown Mcp-Session-Id -> 404 -32001
	cli2.SessionID = "deadbeefdeadbeefdeadbeefdeadbeef"
	msgUnk, _, stUnk := cli2.Call(t, 3, "ping", nil)
	if stUnk != http.StatusNotFound || msgUnk.Error == nil || msgUnk.Error.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("unknown session = (status=%d, err=%+v), want 404/-32001", stUnk, msgUnk.Error)
	}

	// (d) missing Mcp-Session-Id when require_session_id: false -> 200
	cli1NoSid := env1.NewMCPClient("c1")
	msgDefault, _, stDefault := cli1NoSid.Call(t, 4, "ping", nil)
	if stDefault != http.StatusOK || msgDefault.Error != nil {
		t.Fatalf("missing session with require_session_id=false = (status=%d, err=%+v), want 200", stDefault, msgDefault.Error)
	}

	// (e) Daemon 2: require_session_id: true
	env2 := NewE2EEnv(t,
		WithClient("c1", "dev-standard"),
		WithConfigMutator(func(c *config.Config) {
			c.Server.RequireSessionID = true
		}),
	)
	_ = env2.StartDaemon(t)
	cliReq := env2.NewMCPClient("c1")
	msgReq, _, stReq := cliReq.Call(t, 5, "ping", nil)
	if stReq != http.StatusBadRequest || msgReq.Error == nil || msgReq.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("missing session with require_session_id=true = (status=%d, err=%+v), want 400/-32600", stReq, msgReq.Error)
	}
}

func TestTier2_Gateway_TraceparentBoundaryValues(t *testing.T) {
	env := NewE2EEnv(t)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")

	validTPRe := regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-01$`)
	cases := []struct {
		name      string
		tp        string
		wantTrace string
	}{
		{name: "version_ff", tp: "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		{name: "all_zero_trace", tp: "00-00000000000000000000000000000000-00f067aa0ba902b7-01"},
		{name: "all_zero_parent", tp: "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"},
		{name: "invalid_flags_zz", tp: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz", wantTrace: "4bf92f3577b34da6a3ce929d0e0e4736"},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, hdrs, st := cli.Call(t, i+1, "ping", nil, http.Header{"Traceparent": []string{tc.tp}})
			if st != http.StatusOK || msg.Error != nil {
				t.Fatalf("ping failed: status=%d err=%+v", st, msg.Error)
			}
			got := hdrs.Get("Traceparent")
			if !validTPRe.MatchString(got) {
				t.Fatalf("response Traceparent = %q, invalid format", got)
			}
			parts := strings.Split(got, "-")
			if tc.wantTrace != "" {
				if parts[1] != tc.wantTrace || parts[3] != "01" {
					t.Fatalf("Traceparent = %q, want trace %s and flags 01", got, tc.wantTrace)
				}
			} else {
				if parts[1] == "00000000000000000000000000000000" || parts[1] == "4bf92f3577b34da6a3ce929d0e0e4736" {
					t.Fatalf("expected freshly minted non-zero traceID, got %q", got)
				}
			}
		})
	}
}

func TestTier2_Gateway_ToolsCallParamsAndUpstreamErrors(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithMockStdioUpstream("boom", "upstream_error", nil),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	badParamCases := []struct {
		name   string
		params any
	}{
		{name: "empty_params", params: map[string]any{}},
		{name: "no_separator", params: map[string]any{"name": "no_separator"}},
		{name: "empty_upstream", params: map[string]any{"name": "__missing_upstream"}},
		{name: "empty_tool", params: map[string]any{"name": "alpha__"}},
	}
	for i, tc := range badParamCases {
		t.Run(tc.name, func(t *testing.T) {
			msg, _, st := cli.Call(t, 10+i, "tools/call", tc.params)
			if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeInvalidParams {
				t.Fatalf("got (status=%d, err=%+v), want 200/%d", st, msg.Error, core.ErrCodeInvalidParams)
			}
		})
	}

	t.Run("nonexistent_upstream", func(t *testing.T) {
		msg, _, st := cli.ToolsCall(t, 20, "nonexistent__tool", map[string]any{})
		if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeInvalidParams {
			t.Fatalf("got (status=%d, err=%+v), want 200/%d", st, msg.Error, core.ErrCodeInvalidParams)
		}
	})

	t.Run("upstream_jsonrpc_error", func(t *testing.T) {
		msg, _, st := cli.ToolsCall(t, 21, "boom__echo", map[string]any{"note": "hi"})
		if st != http.StatusOK || msg.Error == nil || msg.Error.Code != -32099 {
			t.Fatalf("got (status=%d, err=%+v), want 200/-32099", st, msg.Error)
		}
	})

	t.Run("double_underscore_upstream_rejected", func(t *testing.T) {
		badCfgPath := filepath.Join(t.TempDir(), "bad.yaml")
		raw := "server:\n  listen: 127.0.0.1:0\nupstreams:\n  foo__bar:\n    transport: stdio\n    command: /bin/true\n"
		if err := os.WriteFile(badCfgPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("write bad.yaml: %v", err)
		}
		if _, err := config.Load(badCfgPath); err == nil {
			t.Fatalf("expected config.Load to reject upstream name containing '__'")
		}
	})

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
	events := ReadAuditEvents(t, env.AuditLogPath)
	foundErr := false
	for _, ev := range events {
		if ev.Upstream == "boom" && ev.Verdict == "ERROR" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("expected ERROR audit event for boom upstream")
	}
}

func TestTier2_Gateway_InvalidUpstreamHTTP200Response(t *testing.T) {
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		InvalidJSONOn200: true,
	})
	env := NewE2EEnv(t, WithUpstream("badhttp", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           httpSrv.URL,
		AllowLoopback: true,
		Trust:         "trusted",
	}))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	// Populate tools/list first so tools/call invokes upstream directly.
	tools, _ := cli.ToolsList(t, 2)
	if len(tools) != 1 {
		t.Fatalf("expected 1 tool from badhttp, got %+v", tools)
	}

	// Bound call to 2.5s so an unlanded M2 hang fails quickly instead of hanging 45s.
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	msg, _, st := cli.CallContext(t, ctx, 3, "tools/call", map[string]any{
		"name":      "badhttp__web_search",
		"arguments": map[string]any{"query": "hello"},
	})
	if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeUpstreamExec {
		t.Fatalf("expected prompt error %d for invalid JSON on HTTP 200, got status=%d err=%+v", core.ErrCodeUpstreamExec, st, msg.Error)
	}
}
