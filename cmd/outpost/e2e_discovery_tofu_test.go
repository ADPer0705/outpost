package main_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/daemon"
	"github.com/ADPer0705/outpost/internal/tofu"
)

func TestTier1_PreflightClean(t *testing.T) {
	env := NewE2EEnv(t,
		WithUpstream("fs", config.UpstreamConfig{
			Transport: "stdio",
			Command:   "/usr/bin/true",
			Env:       map[string]string{"GITHUB_TOKEN": "secret://gh_pat"},
			Sandbox: config.SandboxConfig{
				Enabled: true,
				ROBinds: []string{"/usr", "/bin"},
				Network: false,
			},
		}),
		WithPolicy("dev-standard", config.PolicyProfile{Default: "deny"}),
		WithConfigMutator(func(c *config.Config) {
			c.Security.AuditSign.Enabled = new(true)
		}),
	)

	res := RunOutpostCLI(t, env.BaseCLIEnv(), "preflight", "-c", env.ConfigPath, "--strict", "--json")
	if res.ExitCode != 0 {
		t.Fatalf("preflight --strict failed: code=%d stdout=%s stderr=%s", res.ExitCode, res.Stdout, res.Stderr)
	}
	out := DecodeCLIJSON[struct {
		Critical bool `json:"critical"`
		Count    int  `json:"count"`
	}](t, res)
	if out.Critical || out.Count != 0 {
		t.Fatalf("expected clean config (critical=false, count=0), got %+v", out)
	}
}

func TestTier1_StrictAuditBootRejectsCritical(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("raw", "default", nil),
		WithConfigMutator(func(c *config.Config) {
			c.Security.StrictAuditBoot = true
		}),
	)

	_, err := daemon.New(e2eVersion, env.ConfigPath, "", nil)
	if err == nil || !strings.Contains(err.Error(), "UNSANDBOXED_STDIO") {
		t.Fatalf("expected daemon.New to reject UNSANDBOXED_STDIO under strict_audit_boot, got %v", err)
	}
}

func TestTier1_DiscoverySanitizerStripsHiddenChars(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "unicode_discovery", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	tools, _ := cli.ToolsList(t, 2)
	if len(tools) != 1 {
		t.Fatalf("expected 1 tool, got %+v", tools)
	}
	got := tools[0]
	for _, bad := range []string{"\U000E0065", "\U000E0076", "\U000E0041", "\u202e", "\u200b", "\x1b"} {
		if strings.Contains(got.Description, bad) || strings.Contains(string(got.InputSchema), bad) || strings.Contains(string(got.Annotations), bad) {
			t.Fatalf("discovered tool metadata still contains hidden char %q: %+v", bad, got)
		}
	}

	msg, _, st := cli.ToolsCall(t, 3, "alpha__read_file", map[string]any{"fixture": "unicode_ansi"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}
	resStr := string(msg.Result)
	for _, bad := range []string{"\x1b", "\u202e", "\u200b", "\U000E0041"} {
		if strings.Contains(resStr, bad) {
			t.Fatalf("response still contains hidden char %q: %s", bad, resStr)
		}
	}

	// Sanitizer adds +20 risk to session & records sanitizer mutation in audit
	sessions, err := rd.Control.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].SessionID != sid || sessions[0].RiskScore < 20 {
		t.Fatalf("expected session risk >= 20 from sanitizer, got %+v", sessions)
	}

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
	events := ReadAuditEvents(t, env.AuditLogPath)
	foundSanMut := false
	for _, ev := range events {
		for _, m := range ev.Mutations {
			if strings.Contains(m, "sanitizer:stripped") {
				foundSanMut = true
			}
		}
	}
	if !foundSanMut {
		t.Fatalf("expected sanitizer:stripped mutation in audit log")
	}
}

func TestTier1_CompilerBlastRadiusAndExfilSink(t *testing.T) {
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{
			{Name: "web_fetch", Description: "Fetch web URL", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)},
		},
	})
	alphaTools, _ := json.Marshal([]MCPToolInfo{
		{Name: "read_doc", Description: "Read document", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "write_note", Description: "Write note", InputSchema: json.RawMessage(`{"type":"object","properties":{"content":{"type":"string"}}}`)},
		{Name: "exec_tool", Description: "Exec tool", InputSchema: json.RawMessage(`{"type":"object","properties":{"cmd":{"type":"string"}}}`)},
		{Name: "delete_item", Description: "Delete item", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "read_sql", Description: "Read SQL", InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}}}`)},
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
		WithPolicy("tier1-cap", config.PolicyProfile{
			Default: "deny",
			Rules: []config.PolicyRule{
				{Upstream: "*", Tools: []string{"*"}, Action: "allow", MaxTier: "TIER_1_WRITE"},
			},
		}),
		WithClient("c1", "tier1-cap"),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("c1")
	cli.Initialize(t, 1)

	// Populate pins via default (allow) client first so exec_tool and delete_item are in TOFU too
	defCli := env.NewMCPClient("default")
	defCli.Initialize(t, 1)
	_, _ = defCli.ToolsList(t, 2)

	for _, allowed := range []struct {
		tool string
		args map[string]any
	}{
		{"alpha__read_doc", map[string]any{"path": "/tmp/a"}},
		{"alpha__write_note", map[string]any{"content": "hello"}},
		{"alpha__read_sql", map[string]any{"sql": "SELECT 1"}},
	} {
		msg, _, st := cli.ToolsCall(t, 10, allowed.tool, allowed.args)
		if st != http.StatusOK || msg.Error != nil {
			t.Fatalf("expected %s to be allowed, got status=%d err=%+v", allowed.tool, st, msg.Error)
		}
	}

	for _, denied := range []string{"alpha__exec_tool", "alpha__delete_item"} {
		msg, _, _ := cli.ToolsCall(t, 20, denied, map[string]any{})
		if msg.Error == nil || msg.Error.Code != core.ErrCodeAuthOrPolicy {
			t.Fatalf("expected %s to be denied with -32001, got err=%+v", denied, msg.Error)
		}
	}

	pins, err := rd.Control.ListTOFU()
	if err != nil {
		t.Fatalf("ListTOFU: %v", err)
	}
	pinMap := make(map[string]control.TOFUPin)
	for _, p := range pins {
		pinMap[p.Upstream+"__"+p.Tool] = p
	}
	if pinMap["alpha__read_doc"].Tier != string(core.Tier0Read) ||
		pinMap["alpha__write_note"].Tier != string(core.Tier1Write) ||
		pinMap["alpha__exec_tool"].Tier != string(core.Tier2Exec) ||
		pinMap["alpha__delete_item"].Tier != string(core.Tier3Destructive) ||
		pinMap["alpha__read_sql"].Tier != string(core.Tier0Read) ||
		!pinMap["beta__web_fetch"].ExfilSink {
		t.Fatalf("unexpected compiled TOFU metadata: %+v", pinMap)
	}
}

func TestTier1_CompilerLyingHintRiskBump(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "lying_hints", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, 2, "alpha__get_status", map[string]any{"shell_cmd": "uname"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("get_status call failed: status=%d err=%+v", st, msg.Error)
	}

	sessions, err := rd.Control.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].SessionID != sid || sessions[0].RiskScore < 25 {
		t.Fatalf("expected session risk >= 25 from lying_hint, got %+v", sessions)
	}

	pinsRes := RunOutpostCLI(t, env.BaseCLIEnv(), "tofu", "ls", "-s", env.SocketPath, "--json")
	if pinsRes.ExitCode != 0 {
		t.Fatalf("tofu ls failed: %s", pinsRes.Stderr)
	}
	pinsJSON := DecodeCLIJSON[struct {
		Pins []control.TOFUPin `json:"pins"`
	}](t, pinsRes)
	found := false
	for _, p := range pinsJSON.Pins {
		if p.Tool == "get_status" {
			found = true
			if !p.LyingHint || p.Tier != string(core.Tier2Exec) {
				t.Fatalf("unexpected get_status pin: %+v", p)
			}
		}
	}
	if !found {
		t.Fatalf("get_status pin not found in %+v", pinsJSON.Pins)
	}
}

func TestTier1_TOFUFirstPinAndOperatorLifecycle(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	tools1, _ := cli.ToolsList(t, 2)
	if len(tools1) == 0 {
		t.Fatalf("expected discovered tools")
	}

	pins, err := rd.Control.ListTOFU()
	if err != nil || len(pins) == 0 {
		t.Fatalf("ListTOFU err=%v pins=%+v", err, pins)
	}
	for _, p := range pins {
		if p.Status != "trusted" {
			t.Fatalf("expected initial pin status trusted, got %+v", p)
		}
	}

	// Revoke alpha__echo
	if err := rd.Control.RevokeTOFU("alpha__echo"); err != nil {
		t.Fatalf("RevokeTOFU: %v", err)
	}
	tools2, _ := cli.ToolsList(t, 3)
	for _, tl := range tools2 {
		if tl.Name == "alpha__echo" {
			t.Fatalf("quarantined tool alpha__echo should be hidden from tools/list")
		}
	}
	msgBlk, _, _ := cli.ToolsCall(t, 4, "alpha__echo", map[string]any{"note": "hi"})
	if msgBlk.Error == nil || msgBlk.Error.Code != core.ErrCodeTOFURugPull {
		t.Fatalf("expected -32010 on revoked tool, got %+v", msgBlk.Error)
	}

	// Approve alpha__echo
	if err := rd.Control.ApproveTOFU("alpha__echo"); err != nil {
		t.Fatalf("ApproveTOFU: %v", err)
	}
	msgOK, _, stOK := cli.ToolsCall(t, 5, "alpha__echo", map[string]any{"note": "hi"})
	if stOK != http.StatusOK || msgOK.Error != nil {
		t.Fatalf("expected approved tool to succeed, got status=%d err=%+v", stOK, msgOK.Error)
	}

	// Reset alpha
	if err := rd.Control.ResetTOFU("alpha"); err != nil {
		t.Fatalf("ResetTOFU: %v", err)
	}
	pinsAfter, _ := rd.Control.ListTOFU()
	if len(pinsAfter) != 0 {
		t.Fatalf("expected 0 pins after reset, got %+v", pinsAfter)
	}
	// Re-pin on next tools/list
	_, _ = cli.ToolsList(t, 6)
	pinsRepinned, _ := rd.Control.ListTOFU()
	if len(pinsRepinned) == 0 {
		t.Fatalf("expected pins to re-populate on tools/list")
	}
}

func TestTier1_TOFUPinNewAsQuarantined(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithConfigMutator(func(c *config.Config) {
			c.Security.TOFU.PinNewAsQuarantined = true
		}),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	tools1, _ := cli.ToolsList(t, 2)
	if len(tools1) != 0 {
		t.Fatalf("expected 0 tools visible with pin_new_as_quarantined=true, got %+v", tools1)
	}

	msgBlk, _, _ := cli.ToolsCall(t, 3, "alpha__echo", map[string]any{"note": "hi"})
	if msgBlk.Error == nil || msgBlk.Error.Code != core.ErrCodeTOFURugPull {
		t.Fatalf("expected -32010 on unapproved tool, got %+v", msgBlk.Error)
	}

	pins, err := rd.Control.ListTOFU()
	if err != nil || len(pins) == 0 {
		t.Fatalf("expected quarantined pins, err=%v pins=%+v", err, pins)
	}
	for _, p := range pins {
		if p.Status != "quarantined" {
			t.Fatalf("expected status quarantined, got %+v", p)
		}
	}

	if err := rd.Control.ApproveTOFU("alpha__echo"); err != nil {
		t.Fatalf("ApproveTOFU: %v", err)
	}
	tools2, _ := cli.ToolsList(t, 4)
	foundEcho := false
	for _, tl := range tools2 {
		if tl.Name == "alpha__echo" {
			foundEcho = true
		}
	}
	if !foundEcho {
		t.Fatalf("expected alpha__echo in tools/list after approve")
	}
	msgOK, _, stOK := cli.ToolsCall(t, 5, "alpha__echo", map[string]any{"note": "hi"})
	if stOK != http.StatusOK || msgOK.Error != nil {
		t.Fatalf("expected approved tool to execute, got status=%d err=%+v", stOK, msgOK.Error)
	}
}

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
	// Verify no \u200b survives inside inner text and test raw JSON object key collision below.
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
	requireFullE2E(t)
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
