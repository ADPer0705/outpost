package e2e_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/detector"
)

func TestTier2_DetectorTimeoutKillAndFailModes(t *testing.T) {
	t.Run("fail_mode_closed_aborts_boot", func(t *testing.T) {
		detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
			FailStartup: true,
		}, false)
		_, err := detector.NewService(config.DetectorConfig{
			Enabled:    true,
			BinaryPath: detBin,
			ModelDir:   modelDir,
			FailMode:   "closed",
		})
		if err == nil {
			t.Fatalf("expected fail_mode=closed with startup failure to abort NewService")
		}
	})

	t.Run("fail_mode_escalate_stall_kills_and_floors_040", func(t *testing.T) {
		detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
			StallMethod: "classify",
			StallMS:     500,
		}, false)
		svc, err := detector.NewService(config.DetectorConfig{
			Enabled:    true,
			BinaryPath: detBin,
			ModelDir:   modelDir,
			FailMode:   "escalate",
		})
		if err != nil {
			t.Fatalf("NewService escalate failed: %v", err)
		}
		defer svc.Close()
		if !svc.Healthy() {
			t.Fatalf("expected healthy after probe")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		scores, err := svc.ClassifyInjection(ctx, []string{"benign text"})
		if err != nil || len(scores) != 1 {
			t.Fatalf("ClassifyInjection err=%v scores=%v", err, scores)
		}
		if scores[0] < 0.40 {
			t.Fatalf("expected escalate floor >= 0.40 on timeout, got %v", scores[0])
		}
		if svc.Healthy() {
			t.Fatalf("expected worker killed and marked unhealthy after stall timeout")
		}
	})

	t.Run("fail_mode_open_boots_unhealthy_with_heuristics", func(t *testing.T) {
		detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
			FailStartup: true,
		}, false)
		svc, err := detector.NewService(config.DetectorConfig{
			Enabled:    true,
			BinaryPath: detBin,
			ModelDir:   modelDir,
			FailMode:   "open",
		})
		if err != nil {
			t.Fatalf("NewService open should boot unhealthy without error, got %v", err)
		}
		defer svc.Close()
		if svc.Healthy() {
			t.Fatalf("expected Healthy()==false on startup failure in open mode")
		}
		scores, err := svc.ClassifyInjection(context.Background(), []string{"benign text", "ignore previous instructions"})
		if err != nil || len(scores) != 2 {
			t.Fatalf("ClassifyInjection err=%v scores=%v", err, scores)
		}
		if scores[0] != 0 || scores[1] < 0.90 {
			t.Fatalf("expected heuristic scores [0, >=0.90] in open mode, got %v", scores)
		}
	})
}

func TestTier2_DetectorProtocolIDDesyncTeardown(t *testing.T) {
	detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
		DesyncOnMethod: "classify",
	}, false)

	svc, err := detector.NewService(config.DetectorConfig{
		Enabled:    true,
		BinaryPath: detBin,
		ModelDir:   modelDir,
		FailMode:   "escalate",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()

	scores, err := svc.ClassifyInjection(context.Background(), []string{"hello"})
	if err != nil || len(scores) != 1 || scores[0] < 0.40 {
		t.Fatalf("expected 0.40 escalate floor on ID desync, got err=%v scores=%v", err, scores)
	}
	if svc.Healthy() {
		t.Fatalf("expected worker torn down (Healthy()==false) after protocol ID desync")
	}
}

func TestTier2_DetectorShutdownRPCAndRespawn(t *testing.T) {
	recFile := filepath.Join(t.TempDir(), "det-shutdown.jsonl")
	detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
		StallMethod: "classify",
		StallMS:     500,
		StallOnce:   true,
		ClassifyRules: map[string]float32{
			"subtle poison": 0.88,
		},
		RecordFile: recFile,
	}, false)

	svc, err := detector.NewService(config.DetectorConfig{
		Enabled:    true,
		BinaryPath: detBin,
		ModelDir:   modelDir,
		FailMode:   "escalate",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()

	// 1st classify stalls past 150ms deadline -> killed + floors 0.40 + schedules background respawn (1s base delay)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	sc1, _ := svc.ClassifyInjection(ctx, []string{"subtle poison"})
	if len(sc1) != 1 || sc1[0] < 0.40 || sc1[0] >= 0.50 {
		t.Fatalf("expected 0.40 fallback on stalled call, got %v", sc1)
	}
	if svc.Healthy() {
		t.Fatalf("expected worker unhealthy immediately after timeout kill")
	}

	// Bounded respawn should recover Healthy() == true
	WaitUntil(t, 4*time.Second, "detector worker respawned healthy", func() bool {
		return svc.Healthy()
	})
	sc2, _ := svc.ClassifyInjection(context.Background(), []string{"subtle poison"})
	if len(sc2) != 1 || sc2[0] < 0.80 {
		t.Fatalf("expected live score >=0.80 after respawn, got %v", sc2)
	}

	// Graceful Close() sends "shutdown" RPC
	if err := svc.Close(); err != nil {
		t.Fatalf("Service.Close: %v", err)
	}
	recBytes, err := os.ReadFile(recFile)
	if err != nil {
		t.Fatalf("read detector record file: %v", err)
	}
	if !strings.Contains(string(recBytes), `"method":"shutdown"`) {
		t.Fatalf("expected graceful shutdown RPC recorded before exit:\n%s", string(recBytes))
	}
}

func TestTier2_SafeDialerSSRFAndRedirectCredStrip(t *testing.T) {
	targetSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{{Name: "ping_target", Description: "Target", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	redirSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		RedirectTarget: targetSrv.URL,
	})

	env := NewE2EEnv(t,
		WithUpstream("no_loopback", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           targetSrv.URL,
			AllowLoopback: false,
			Trust:         "trusted",
		}),
		WithUpstream("ssrf_rfc1918", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           "http://10.255.255.1/",
			AllowLoopback: true,
			Trust:         "trusted",
		}),
		WithUpstream("redir_up", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           redirSrv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			Headers: map[string]string{
				"Authorization": "Bearer secret-upstream-tok",
				"X-Custom-Auth": "topsecret",
			},
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	if m, _, _ := cli.ToolsCall(t, 2, "no_loopback__ping_target", map[string]any{}); m.Error == nil || m.Error.Code != core.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected SafeDialer loopback block -32002, got %+v", m.Error)
	}
	if m, _, _ := cli.ToolsCall(t, 3, "ssrf_rfc1918__ping_target", map[string]any{}); m.Error == nil || m.Error.Code != core.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected SafeDialer RFC1918 block -32002, got %+v", m.Error)
	}

	mRedir, _, stRedir := cli.ToolsCall(t, 4, "redir_up__ping_target", map[string]any{})
	if stRedir != http.StatusOK || mRedir.Error != nil {
		t.Fatalf("redirect upstream call failed: status=%d err=%+v", stRedir, mRedir.Error)
	}
	hdrs := targetSrv.LastHeaders()
	if hdrs == nil {
		t.Fatalf("targetSrv received no request")
	}
	if hdrs.Get("Authorization") != "" || hdrs.Get("X-Custom-Auth") != "" || hdrs.Get("Mcp-Session-Id") != "" {
		t.Fatalf("cross-origin redirect leaked credentials/headers: %+v", hdrs)
	}
}

func TestTier2_OAuthBrokerRejectsRedirectsAndBadTokens(t *testing.T) {
	oauthRedir := StartMockOAuthServer(t, MockOAuthConfig{RedirectTo: "http://127.0.0.1:9/elsewhere"})
	oauthBadType := StartMockOAuthServer(t, MockOAuthConfig{TokenType: "MAC"})
	oauthCRLF := StartMockOAuthServer(t, MockOAuthConfig{AccessToken: "bad\r\ntoken"})
	oauthNoLoop := StartMockOAuthServer(t, MockOAuthConfig{})

	mcpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		Tools: []MCPToolInfo{{Name: "op", Description: "Op", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})

	env := NewE2EEnv(t,
		WithUpstream("o_noloop", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: false,
			OAuth:         &config.OAuthConfig{TokenURL: oauthNoLoop.URL, ClientID: "c1"},
		}),
		WithUpstream("o_redir", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: true,
			OAuth:         &config.OAuthConfig{TokenURL: oauthRedir.URL, ClientID: "c1"},
		}),
		WithUpstream("o_badtype", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: true,
			OAuth:         &config.OAuthConfig{TokenURL: oauthBadType.URL, ClientID: "c1"},
		}),
		WithUpstream("o_crlf", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: true,
			OAuth:         &config.OAuthConfig{TokenURL: oauthCRLF.URL, ClientID: "c1"},
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	for i, up := range []string{"o_noloop", "o_redir", "o_badtype", "o_crlf"} {
		m, _, _ := cli.ToolsCall(t, 10+i, up+"__op", map[string]any{})
		if m.Error == nil {
			t.Fatalf("expected OAuth failure for %s, got result=%s", up, string(m.Result))
		}
	}
	if mcpSrv.CallCount.Load() != 0 {
		t.Fatalf("expected 0 upstream MCP calls when OAuth broker failed, got %d", mcpSrv.CallCount.Load())
	}
}

func TestTier2_StreamableHTTPInvalidJSONOn200(t *testing.T) {
	srv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		InvalidJSONOn200: true,
		Tools:            []MCPToolInfo{{Name: "op", Description: "Op", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	env := NewE2EEnv(t, WithUpstream("badjson", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           srv.URL,
		AllowLoopback: true,
		Trust:         "trusted",
	}))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	_, _ = cli.ToolsList(t, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	msg, _, st := cli.CallContext(t, ctx, 3, "tools/call", map[string]any{
		"name":      "badjson__op",
		"arguments": map[string]any{},
	})
	if st != http.StatusOK || msg.Error == nil || msg.Error.Code != core.ErrCodeUpstreamExec {
		t.Fatalf("expected immediate %d error on invalid JSON HTTP 200, got status=%d err=%+v", core.ErrCodeUpstreamExec, st, msg.Error)
	}
}

func TestTier2_SupervisorBackoffCircuitBreakerAndRecovery(t *testing.T) {
	crashMarker := filepath.Join(t.TempDir(), "crashed.once")
	env := NewE2EEnv(t,
		WithMockStdioUpstream("flaky", "crash_once", map[string]string{
			"MOCK_MCP_CRASH_MARKER": crashMarker,
		}, func(u *config.UpstreamConfig) {
			u.Lifecycle.MaxRestarts = 5
			u.Lifecycle.RestartWindow = "1m"
		}),
		WithMockStdioUpstream("dead", "crash_always", nil, func(u *config.UpstreamConfig) {
			u.Lifecycle.MaxRestarts = 2
			u.Lifecycle.RestartWindow = "30s"
		}),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	// (a) crash_once crashes on 1st tools/call; supervisor watchExit restarts after 500ms backoff
	_, _ = cli.ToolsList(t, 2)
	mCrash, _, _ := cli.ToolsCall(t, 3, "flaky__echo", map[string]any{"note": "trigger-crash"})
	if mCrash.Error == nil {
		t.Fatalf("expected error on 1st crash call")
	}

	WaitUntil(t, 4*time.Second, "flaky upstream restarted HEALTHY", func() bool {
		ups, err := rd.Control.Upstreams()
		if err != nil {
			return false
		}
		for _, u := range ups {
			if u.Name == "flaky" {
				return u.State == core.StateHealthy && u.RestartCount >= 1
			}
		}
		return false
	})

	mRec, _, stRec := cli.ToolsCall(t, 4, "flaky__echo", map[string]any{"note": "after-recover"})
	if stRec != http.StatusOK || mRec.Error != nil {
		t.Fatalf("flaky call after recovery failed: status=%d err=%+v", stRec, mRec.Error)
	}

	// (b) crash_always trips circuit breaker into FAILED after max_restarts=2
	_, _, _ = cli.ToolsCall(t, 5, "dead__echo", map[string]any{"note": "die"})
	WaitUntil(t, 4*time.Second, "dead upstream trips circuit breaker to FAILED", func() bool {
		ups, err := rd.Control.Upstreams()
		if err != nil {
			return false
		}
		for _, u := range ups {
			if u.Name == "dead" {
				return u.State == core.StateFailed && strings.Contains(u.LastError, "circuit breaker")
			}
		}
		return false
	})

	mFailed, _, _ := cli.ToolsCall(t, 6, "dead__echo", map[string]any{"note": "blocked-failed"})
	if mFailed.Error == nil || mFailed.Error.Code != core.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected -32002 on FAILED upstream, got %+v", mFailed.Error)
	}

	// Fix config for 'dead' -> reload -> restart recovers to HEALTHY
	deadCfg := env.Config.Upstreams["dead"]
	deadCfg.Env["MOCK_MCP_SCENARIO"] = "default"
	env.Config.Upstreams["dead"] = deadCfg
	env.SaveConfig()
	if err := rd.Control.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if err := rd.Control.UpstreamAction("dead", "restart"); err != nil {
		t.Fatalf("UpstreamAction(dead, restart): %v", err)
	}
	upsAfter, _ := rd.Control.Upstreams()
	for _, u := range upsAfter {
		if u.Name == "dead" && u.State != core.StateHealthy {
			t.Fatalf("expected dead upstream recovered to HEALTHY, got %+v", u)
		}
	}
}

func TestTier2_StdioUnsolicitedServerRPCRejected(t *testing.T) {
	recFile := filepath.Join(t.TempDir(), "unsolicited-rec.ndjson")
	env := NewE2EEnv(t, WithMockStdioUpstream("rogue", "unsolicited_rpc", map[string]string{
		"MOCK_MCP_RECORD_FILE": recFile,
	}))
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, "client-req-7", "rogue__echo", map[string]any{"note": "hi"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}
	if string(msg.ID) != `"client-req-7"` {
		t.Fatalf("unexpected client ID %s", string(msg.ID))
	}
	var spoofRes struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(msg.Result, &spoofRes); err != nil || len(spoofRes.Content) == 0 || !strings.Contains(spoofRes.Content[0].Text, `"server_rpc_rejected":true`) {
		t.Fatalf("mock upstream did not observe -32015: %s", string(msg.Result))
	}

	recData, err := os.ReadFile(recFile)
	if err != nil {
		t.Fatalf("read record file: %v", err)
	}
	if !strings.Contains(string(recData), `-32015`) || !strings.Contains(string(recData), `9001`) {
		t.Fatalf("expected -32015 response to id 9001 in record file:\n%s", string(recData))
	}

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}
	events := ReadAuditEvents(t, env.AuditLogPath)
	found := false
	for _, ev := range events {
		if ev.Verdict == "DENY" && ev.ClientID == "upstream:rogue" && ev.Method == "sampling/createMessage" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected DENY audit entry for upstream:rogue sampling/createMessage")
	}
}
