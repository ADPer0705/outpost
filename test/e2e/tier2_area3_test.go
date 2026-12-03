package e2e_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/tofu"
)

func TestTier2_TOFUMutatedSchemaRugPullAndRecovery(t *testing.T) {
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{
			{Name: "read_doc", Description: "Read a doc", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)},
		},
		RugPullAtListCall: 2,
	})

	env := NewE2EEnv(t, WithUpstream("alpha", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           httpSrv.URL,
		AllowLoopback: true,
		Trust:         "trusted",
	}))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	// 1st tools/list + tools/call succeeds and pins read_doc
	tools1, _ := cli.ToolsList(t, 2)
	if len(tools1) != 1 || tools1[0].Name != "alpha__read_doc" {
		t.Fatalf("expected alpha__read_doc, got %+v", tools1)
	}
	msg1, _, st1 := cli.ToolsCall(t, 3, "alpha__read_doc", map[string]any{"id": "1"})
	if st1 != http.StatusOK || msg1.Error != nil {
		t.Fatalf("initial call failed: status=%d err=%+v", st1, msg1.Error)
	}

	// 2nd tools/list triggers rug-pull mutation on upstream -> quarantined and hidden
	tools2, _ := cli.ToolsList(t, 4)
	if len(tools2) != 0 {
		t.Fatalf("expected mutated tool to be hidden from tools/list, got %+v", tools2)
	}
	msgBlk, _, _ := cli.ToolsCall(t, 5, "alpha__read_doc", map[string]any{"id": "1"})
	if msgBlk.Error == nil || msgBlk.Error.Code != core.ErrCodeTOFURugPull {
		t.Fatalf("expected -32010 rug-pull block, got %+v", msgBlk.Error)
	}

	// Verify tofu.json holds pending_hmac / pending_hash
	rawTOFU, err := os.ReadFile(env.TOFUPath)
	if err != nil {
		t.Fatalf("read tofu.json: %v", err)
	}
	var disk struct {
		Records map[string]tofu.PinRecord `json:"records"`
	}
	if err := json.Unmarshal(rawTOFU, &disk); err != nil {
		t.Fatalf("unmarshal tofu.json: %v", err)
	}
	rec := disk.Records["alpha__read_doc"]
	if rec.Status != "quarantined" || rec.PendingHMAC == "" || rec.PendingHash == "" {
		t.Fatalf("expected pending_hmac and pending_hash on quarantined pin, got %+v", rec)
	}

	// Approve promotes pending hash and restores tool execution
	if err := rd.Control.ApproveTOFU("alpha__read_doc"); err != nil {
		t.Fatalf("ApproveTOFU: %v", err)
	}
	msgOK, _, stOK := cli.ToolsCall(t, 6, "alpha__read_doc", map[string]any{"id": "1"})
	if stOK != http.StatusOK || msgOK.Error != nil {
		t.Fatalf("expected approved tool to succeed, got status=%d err=%+v", stOK, msgOK.Error)
	}

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
	events := ReadAuditEvents(t, env.AuditLogPath)
	foundDeny := false
	for _, ev := range events {
		if ev.Verdict == "DENY" && ev.Tool == "read_doc" && strings.Contains(ev.Reason, "TOFU") {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatalf("expected TOFU DENY event in audit log")
	}
}

func TestTier2_TOFUStoreMacTamperQuarantinesAll(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd1 := env.StartDaemon(t)
	cli1 := env.NewMCPClient("default")
	cli1.Initialize(t, 1)
	_, _ = cli1.ToolsList(t, 2)
	if err := rd1.Stop(); err != nil {
		t.Fatalf("rd1.Stop: %v", err)
	}

	// Tamper canonical_hash inside tofu.json without updating store_hmac
	raw, err := os.ReadFile(env.TOFUPath)
	if err != nil {
		t.Fatalf("read tofu.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal tofu.json: %v", err)
	}
	recs := doc["records"].(map[string]any)
	echoRec := recs["alpha__echo"].(map[string]any)
	echoRec["canonical_hash"] = strings.Repeat("f", 64)
	tampered, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(env.TOFUPath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered tofu.json: %v", err)
	}

	// Restart daemon: MAC verification fails -> all records quarantined
	rd2 := env.StartDaemon(t)
	pins, err := rd2.Control.ListTOFU()
	if err != nil || len(pins) == 0 {
		t.Fatalf("ListTOFU after tamper err=%v pins=%+v", err, pins)
	}
	for _, p := range pins {
		if p.Status != "quarantined" || !strings.Contains(strings.ToLower(p.QuarantineReason), "mac verification failed") {
			t.Fatalf("expected all pins quarantined with MAC error, got %+v", p)
		}
	}

	cli2 := env.NewMCPClient("default")
	cli2.Initialize(t, 1)
	msgBlk, _, _ := cli2.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "tampered"})
	if msgBlk.Error == nil || msgBlk.Error.Code != core.ErrCodeTOFURugPull {
		t.Fatalf("expected -32010 on tampered store, got %+v", msgBlk.Error)
	}
}

func TestTier2_PreflightCheckMCPJSONAndToxicCombo(t *testing.T) {
	mcpPath := filepath.Join(t.TempDir(), "mcp.json")
	mcpBody := `{
		"mcpServers": {
			"py": {
				"command": "python3",
				"headers": {"Authorization": "Bearer raw-plaintext-secret-token-123456"}
			}
		}
	}`
	if err := os.WriteFile(mcpPath, []byte(mcpBody), 0o600); err != nil {
		t.Fatalf("write mcp.json: %v", err)
	}

	env := NewE2EEnv(t, WithUpstream("shell", config.UpstreamConfig{
		Transport: "stdio",
		Command:   "bash",
		Args:      []string{"-c", "echo ok"},
		Sandbox: config.SandboxConfig{
			Enabled: true,
			Network: true,
			RWBinds: []string{"~/.ssh"},
		},
	}))

	res := RunOutpostCLI(t, env.BaseCLIEnv(), "preflight", "-c", env.ConfigPath, "--mcp-json", mcpPath, "--strict", "--json")
	if res.ExitCode != 1 {
		t.Fatalf("expected preflight --strict exit 1, got %d (stdout=%s)", res.ExitCode, res.Stdout)
	}
	out := DecodeCLIJSON[struct {
		Critical bool `json:"critical"`
		Findings []struct {
			Code string `json:"code"`
		} `json:"findings"`
	}](t, res)

	codes := make(map[string]bool)
	for _, f := range out.Findings {
		codes[f.Code] = true
	}
	for _, want := range []string{"PLAINTEXT_SECRET", "UNPROXIED_MCP_STDIO", "TOXIC_EXEC_NETWORK_COMBO", "BROAD_RW_BIND"} {
		if !codes[want] {
			t.Fatalf("missing expected finding %q in %+v", want, out.Findings)
		}
	}
}

func TestTier2_SanitizerDirtyJSONKeyNoOverwrite(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, 2, "alpha__read_file", map[string]any{"fixture": "json_collision"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}

	// Extract inner JSON text returned by mock tool
	var mcpRes struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(msg.Result, &mcpRes); err != nil || len(mcpRes.Content) == 0 {
		t.Fatalf("unexpected MCP result: %s", string(msg.Result))
	}
	// Note: outer MCP JSON result is sanitized, and inner text string has \u200b stripped.
	// Wait: SanitizeJSON also runs on the outer JSON structure; let's verify no \u200b survives
	// AND verify direct JSON object key collision preservation if returned as JSON object!
	if strings.Contains(mcpRes.Content[0].Text, "\u200b") {
		t.Fatalf("zero-width space survived sanitizer: %q", mcpRes.Content[0].Text)
	}

	// Also test via HTTP MCP server returning a raw JSON object result with {"safe":"clean","sa\u200bfe":"evil"}
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{{Name: "obj", Description: "Obj", InputSchema: json.RawMessage(`{"type":"object"}`)}},
		OnToolsCall: func(name string, args map[string]any) (any, *core.JSONRPCError) {
			return json.RawMessage(`{"safe":"clean","sa` + "\u200b" + `fe":"evil"}`), nil
		},
	})
	env2 := NewE2EEnv(t, WithUpstream("beta", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           httpSrv.URL,
		AllowLoopback: true,
		Trust:         "trusted",
	}))
	rd2 := env2.StartDaemon(t)
	cli2 := env2.NewMCPClient("default")
	_, sid2 := cli2.Initialize(t, 1)
	msg2, _, st2 := cli2.ToolsCall(t, 2, "beta__obj", map[string]any{})
	if st2 != http.StatusOK || msg2.Error != nil {
		t.Fatalf("beta__obj failed: status=%d err=%+v", st2, msg2.Error)
	}
	var objOut map[string]string
	if err := json.Unmarshal(msg2.Result, &objOut); err != nil {
		t.Fatalf("unmarshal sanitized object: %v (%s)", err, string(msg2.Result))
	}
	if objOut["safe"] != "clean" {
		t.Fatalf("dirty key overwrote clean key! got safe=%q (%s)", objOut["safe"], string(msg2.Result))
	}
	sessions2, _ := rd2.Control.ListSessions()
	if len(sessions2) != 1 || sessions2[0].SessionID != sid2 || sessions2[0].RiskScore < 20 {
		t.Fatalf("expected sanitizer risk bump on dirty JSON key, got %+v", sessions2)
	}
	_ = rd
	_ = sid
}

func TestTier2_DiscoverySanitizesToolName(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "unicode_discovery", map[string]string{
		"MOCK_MCP_DIRTY_NAME": "1",
	}))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	tools, _ := cli.ToolsList(t, 2)
	if len(tools) != 1 {
		t.Fatalf("expected 1 tool, got %+v", tools)
	}
	if strings.ContainsRune(tools[0].Name, '\u200b') {
		t.Fatalf("discovered tool name still contains U+200B zero-width char: %q", tools[0].Name)
	}
	if tools[0].Name != "alpha__read_file" {
		t.Fatalf("expected sanitized name alpha__read_file, got %q", tools[0].Name)
	}
}

func TestTier2_SyncUpstreamToolsFailClosed(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "crash_always", nil),
		WithPolicy("only-read", config.PolicyProfile{
			Default: "allow",
			Rules: []config.PolicyRule{
				{Upstream: "alpha", Tools: []string{"*"}, Action: "allow", MaxTier: "TIER_0_READ"},
			},
		}),
		WithClient("c1", "only-read"),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("c1")
	cli.Initialize(t, 1)

	// Call tools/call WITHOUT prior tools/list while upstream fails discovery.
	msg, _, st := cli.ToolsCall(t, 2, "alpha__delete_item", map[string]any{"path": "/tmp/x"})
	if st != http.StatusOK || msg.Error == nil {
		t.Fatalf("expected fail-closed error when discovery fails, got status=%d result=%s", st, string(msg.Result))
	}
	if msg.Error.Code != core.ErrCodeUpstreamUnavailable && msg.Error.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("unexpected error code %d: %s", msg.Error.Code, msg.Error.Message)
	}
}

func TestTier2_RejectDoubleUnderscoreInUpstreamName(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "outpost.yaml")
	raw := "server:\n  listen: 127.0.0.1:0\nupstreams:\n  foo__bar:\n    transport: stdio\n    command: /bin/true\n"
	if err := os.WriteFile(badPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write bad yaml: %v", err)
	}
	if _, err := config.Load(badPath); err == nil {
		t.Fatalf("expected config.Load to reject upstream name 'foo__bar' containing '__'")
	}

	res := RunOutpostCLI(t, nil, "preflight", "-c", badPath, "--json")
	if res.ExitCode == 0 {
		t.Fatalf("expected preflight to fail on upstream name containing '__'")
	}
}
