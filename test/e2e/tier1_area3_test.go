package e2e_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/daemon"
)

func TestTier1_PreflightCleanAndAuditConfig(t *testing.T) {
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
