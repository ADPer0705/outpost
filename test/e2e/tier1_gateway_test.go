package e2e_test

import (
	"encoding/json"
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

	// 3. notifications/cancelled (id: null) -> 202 Accepted, IS broadcast to healthy upstream
	rawCancel := []byte(`{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled","params":{"requestId":99}}`)
	resp2 := cli.CallRawJSON(t, rawCancel)
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/cancelled status = %d, want 202", resp2.StatusCode)
	}
	if len(resp2.Body) != 0 {
		t.Fatalf("notifications/cancelled body = %q, want empty", string(resp2.Body))
	}

	WaitUntil(t, 2*time.Second, "notifications/cancelled recorded by upstream", func() bool {
		b, err := os.ReadFile(recFile)
		return err == nil && strings.Contains(string(b), "notifications/cancelled")
	})

	recData, err := os.ReadFile(recFile)
	if err != nil {
		t.Fatalf("read record file: %v", err)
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
