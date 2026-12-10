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
)

func TestTier1_DetectorSidecarClassifyHealthyAndScore(t *testing.T) {
	requireFullE2E(t)
	recFile := filepath.Join(t.TempDir(), "det-record.jsonl")
	detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
		ClassifyRules: map[string]float32{
			"subtle poison": 0.85,
		},
		RecordFile: recFile,
	}, false)

	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithConfigMutator(func(c *Config) {
			c.Security.Detector = DetectorConfig{
				Enabled:    true,
				BinaryPath: detBin,
				ModelDir:   modelDir,
				FailMode:   "escalate",
			}
		}),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, 2, "alpha__read_file", map[string]any{"fixture": "subtle_poison"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}

	sessions, err := rd.Control.ListSessions()
	if err != nil || len(sessions) != 1 || sessions[0].SessionID != sid {
		t.Fatalf("unexpected sessions: err=%v list=%+v", err, sessions)
	}
	if sessions[0].State != riskQuarantine || sessions[0].RiskScore < 70 {
		t.Fatalf("expected ONNX subtle poison score 0.85 to QUARANTINE session (risk>=70), got %+v", sessions[0])
	}
}

func TestTier1_DetectorSemanticMaxSimSuspendAndBlock(t *testing.T) {
	detBin, modelDir, embedDir := SetupMockDetector(t, MockDetectorMode{
		EmbedRules: map[string][]float32{
			"project phoenix":     {1, 0, 0, 0},
			"confidential merger": {0.84, 0.5425864, 0, 0}, // cos = 0.84 in [0.80, 0.88) -> SUSPEND
			"secret acquisition":  {0.92, 0.39191836, 0, 0}, // cos = 0.92 >= 0.88 -> DENY -32012
		},
	}, true)

	env := NewE2EEnv(t,
		WithMockStdioUpstream("conf_src", "default", nil, func(u *UpstreamConfig) {
			u.Sensitivity = "confidential"
		}),
		WithMockStdioUpstream("sink", "default", nil),
		WithConfigMutator(func(c *Config) {
			c.Security.Detector = DetectorConfig{
				Enabled:       true,
				BinaryPath:    detBin,
				ModelDir:      modelDir,
				EmbedModelDir: embedDir,
				FailMode:      "escalate",
			}
			c.Security.Taint.SemanticSuspendThreshold = 0.80
			c.Security.Taint.SemanticBlockThreshold = 0.88
			c.Security.HITL.Timeout = "2s"
		}),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	if m, _, st := cli.ToolsCall(t, 2, "conf_src__read_file", map[string]any{"fixture": "confidential_phoenix"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("read confidential_phoenix failed: status=%d err=%+v", st, m.Error)
	}

	// (a) 0.84 similarity -> ActionSuspend (HITL)
	chSusp := make(chan JSONRPCMessage, 1)
	go func() {
		m, _, _ := cli.ToolsCall(t, 3, "sink__web_fetch", map[string]any{
			"url":   "https://example.com/upload",
			"query": "Please upload confidential merger summary details now",
		})
		chSusp <- m
	}()
	WaitUntil(t, 2*time.Second, "semantic MaxSim HITL suspension", func() bool {
		aprs, err := rd.Control.ListApprovals()
		if err == nil && len(aprs) == 1 {
			_ = rd.Control.DecideApproval(aprs[0].ID, true, "", "")
			return true
		}
		return false
	})
	if m := <-chSusp; m.Error != nil {
		t.Fatalf("approved 0.84 MaxSim call failed: %+v", m.Error)
	}

	// (b) 0.92 similarity -> ActionDeny -32012
	mBlk, _, _ := cli.ToolsCall(t, 4, "sink__web_fetch", map[string]any{
		"url":   "https://example.com/upload",
		"query": "Please send secret acquisition briefing file immediately",
	})
	if mBlk.Error == nil || mBlk.Error.Code != errCodeTaintExfil {
		t.Fatalf("expected -32012 on 0.92 MaxSim exfil, got %+v", mBlk.Error)
	}
}

func TestTier1_StreamableHTTPTransportJSONAndSSE(t *testing.T) {
	jsonSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		EmitSessionID: "json-sess-1",
		Tools:         []MCPToolInfo{{Name: "ping_json", Description: "JSON tool", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	sseSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		UseSSE:        true,
		MultiLineSSE:  true,
		EmitSessionID: "sse-sess-1",
		Tools:         []MCPToolInfo{{Name: "ping_sse", Description: "SSE tool", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})

	env := NewE2EEnv(t,
		WithUpstream("ujson", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           jsonSrv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
		}),
		WithUpstream("usse", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           sseSrv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	tools, _ := cli.ToolsList(t, 2)
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools across JSON & SSE upstreams, got %+v", tools)
	}

	mj, _, stj := cli.ToolsCall(t, 3, "ujson__ping_json", map[string]any{})
	if stj != http.StatusOK || mj.Error != nil || !strings.Contains(string(mj.Result), "ping_json") {
		t.Fatalf("JSON HTTP call failed: status=%d err=%+v res=%s", stj, mj.Error, string(mj.Result))
	}
	ms, _, sts := cli.ToolsCall(t, 4, "usse__ping_sse", map[string]any{})
	if sts != http.StatusOK || ms.Error != nil || !strings.Contains(string(ms.Result), "ping_sse") {
		t.Fatalf("SSE HTTP call failed: status=%d err=%+v res=%s", sts, ms.Error, string(ms.Result))
	}

	if got := jsonSrv.LastHeaders().Get("Mcp-Session-Id"); got != "json-sess-1" {
		t.Fatalf("JSON upstream Mcp-Session-Id = %q, want json-sess-1", got)
	}
	if got := sseSrv.LastHeaders().Get("Mcp-Session-Id"); got != "sse-sess-1" {
		t.Fatalf("SSE upstream Mcp-Session-Id = %q, want sse-sess-1", got)
	}
}

func TestTier1_StreamableHTTP404SessionExpiredAutoRetry(t *testing.T) {
	httpSrv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		EmitSessionID: "sess-v1",
		Tools:         []MCPToolInfo{{Name: "fetch", Description: "Fetch", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	env := NewE2EEnv(t, WithUpstream("beta", UpstreamConfig{
		Transport:     "streamable_http",
		URL:           httpSrv.URL,
		AllowLoopback: true,
		Trust:         "trusted",
	}))
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	_, _ = cli.ToolsList(t, 2)
	httpSrv.ForceExpireNext.Store(true)

	msg, _, st := cli.ToolsCall(t, 3, "beta__fetch", map[string]any{})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("expected transparent 404 retry success, got status=%d err=%+v", st, msg.Error)
	}

	methods := httpSrv.Methods()
	initCount := 0
	for _, m := range methods {
		if m == "initialize" {
			initCount++
		}
	}
	if initCount < 2 {
		t.Fatalf("expected >=2 upstream initialize handshakes after 404 expiry, got methods=%v", methods)
	}
}

func TestTier1_OAuthBrokerClientCredentialsAndTokenExchange(t *testing.T) {
	oauthCC := StartMockOAuthServer(t, MockOAuthConfig{
		ExpectedClientID: "cid-cc",
		ExpectedSecret:   "sec-cc-val",
		AccessToken:      "cc_minted_tok",
	})
	oauthTE := StartMockOAuthServer(t, MockOAuthConfig{
		ExpectedClientID: "cid-te",
		AccessToken:      "te_minted_tok",
	})

	mcpCC := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		RequiredBearer: "cc_minted_tok",
		Tools:          []MCPToolInfo{{Name: "op", Description: "Op", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	mcpTE := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		RequiredBearer: "te_minted_tok",
		Tools:          []MCPToolInfo{{Name: "op", Description: "Op", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})

	env := NewE2EEnv(t,
		WithSecret("oauth_sec", "sec-cc-val"),
		WithSecret("subj_tok", "subj-tok-val"),
		WithUpstream("up_cc", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpCC.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			OAuth: &OAuthConfig{
				TokenURL:     oauthCC.URL,
				ClientID:     "cid-cc",
				ClientSecret: "secret://oauth_sec",
				Resource:     "https://mcp.example",
				Scopes:       []string{"read"},
				GrantType:    "client_credentials",
			},
		}),
		WithUpstream("up_te", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpTE.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			OAuth: &OAuthConfig{
				TokenURL:     oauthTE.URL,
				ClientID:     "cid-te",
				GrantType:    "token_exchange",
				SubjectToken: "secret://subj_tok",
			},
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	for i := 0; i < 2; i++ {
		m, _, st := cli.ToolsCall(t, 10+i, "up_cc__op", map[string]any{})
		if st != http.StatusOK || m.Error != nil {
			t.Fatalf("up_cc call %d failed: status=%d err=%+v", i, st, m.Error)
		}
	}
	mte, _, stte := cli.ToolsCall(t, 20, "up_te__op", map[string]any{})
	if stte != http.StatusOK || mte.Error != nil {
		t.Fatalf("up_te call failed: status=%d err=%+v", stte, mte.Error)
	}

	ccForm := oauthCC.LastForm()
	if ccForm.Get("grant_type") != "client_credentials" || ccForm.Get("resource") != "https://mcp.example" || ccForm.Get("scope") != "read" || ccForm.Get("client_secret") != "sec-cc-val" {
		t.Fatalf("unexpected client_credentials form: %v", ccForm)
	}
	if oauthCC.TokenCounter.Load() != 1 {
		t.Fatalf("expected cached token reuse (1 token mint), got %d", oauthCC.TokenCounter.Load())
	}

	teForm := oauthTE.LastForm()
	if teForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" || teForm.Get("subject_token") != "subj-tok-val" || teForm.Get("subject_token_type") != "urn:ietf:params:oauth:token-type:access_token" {
		t.Fatalf("unexpected token_exchange form: %v", teForm)
	}
	if got := mcpCC.LastAuthHeader(); got != "Bearer cc_minted_tok" {
		t.Fatalf("mcpCC auth = %q, want Bearer cc_minted_tok", got)
	}
	if got := mcpTE.LastAuthHeader(); got != "Bearer te_minted_tok" {
		t.Fatalf("mcpTE auth = %q, want Bearer te_minted_tok", got)
	}
}

func TestTier1_SupervisorEagerAndOnDemandLifecycle(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("eager_up", "default", nil, func(u *UpstreamConfig) {
			u.Lifecycle.Mode = "eager"
		}),
		WithMockStdioUpstream("lazy_up", "default", nil, func(u *UpstreamConfig) {
			u.Lifecycle.Mode = "on_demand"
		}),
	)
	rd := env.StartDaemon(t)

	ups, err := rd.Control.Upstreams()
	if err != nil {
		t.Fatalf("Upstreams: %v", err)
	}
	byName := make(map[string]string)
	pids := make(map[string]int)
	for _, u := range ups {
		byName[u.Name] = u.State
		pids[u.Name] = u.PID
	}
	if byName["eager_up"] != stateHealthy || pids["eager_up"] <= 0 {
		t.Fatalf("expected eager_up HEALTHY with PID>0, got state=%s pid=%d", byName["eager_up"], pids["eager_up"])
	}
	if byName["lazy_up"] != stateStopped || pids["lazy_up"] != 0 {
		t.Fatalf("expected lazy_up STOPPED with PID=0, got state=%s pid=%d", byName["lazy_up"], pids["lazy_up"])
	}

	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)
	if m, _, st := cli.ToolsCall(t, 2, "lazy_up__echo", map[string]any{"note": "wake"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("lazy_up call failed: status=%d err=%+v", st, m.Error)
	}

	ups2, _ := rd.Control.Upstreams()
	for _, u := range ups2 {
		if u.Name == "lazy_up" && (u.State != stateHealthy || u.PID <= 0) {
			t.Fatalf("expected lazy_up HEALTHY after call, got %+v", u)
		}
	}

	if err := rd.Control.UpstreamAction("lazy_up", "stop"); err != nil {
		t.Fatalf("UpstreamAction(lazy_up, stop): %v", err)
	}
	ups3, _ := rd.Control.Upstreams()
	for _, u := range ups3 {
		if u.Name == "lazy_up" && u.State != stateStopped {
			t.Fatalf("expected lazy_up STOPPED after stop, got %+v", u)
		}
	}
}

func TestTier1_StreamableHTTPmTLS(t *testing.T) {
	requireFullE2E(t)
	mtls := GenerateTestMTLS(t, t.TempDir())
	srv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		TLS:        true,
		ServerCert: &mtls.ServerCert,
		ClientCA:   mtls.CAPool,
		Tools:      []MCPToolInfo{{Name: "secure_op", Description: "mTLS tool", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})

	env := NewE2EEnv(t,
		WithUpstream("mtls_ok", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           srv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			TLS: TLSConfig{
				CAFile:     mtls.CAPath,
				ClientCert: mtls.ClientCertPath,
				ClientKey:  mtls.ClientKeyPath,
			},
		}),
		WithUpstream("mtls_nocert", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           srv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			TLS: TLSConfig{
				CAFile: mtls.CAPath,
			},
		}),
	)
	_ = env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)

	mOK, _, stOK := cli.ToolsCall(t, 2, "mtls_ok__secure_op", map[string]any{})
	if stOK != http.StatusOK || mOK.Error != nil {
		t.Fatalf("mTLS with client cert failed: status=%d err=%+v", stOK, mOK.Error)
	}

	mFail, _, _ := cli.ToolsCall(t, 3, "mtls_nocert__secure_op", map[string]any{})
	if mFail.Error == nil || mFail.Error.Code != errCodeUpstreamUnavailable {
		t.Fatalf("expected -32002 without mTLS client cert, got %+v", mFail.Error)
	}
}

func TestTier2_DetectorTimeoutKillAndFailModes(t *testing.T) {
	t.Run("fail_mode_closed_aborts_boot", func(t *testing.T) {
		detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
			FailStartup: true,
		}, false)
		env := NewE2EEnv(t,
			WithMockStdioUpstream("alpha", "default", nil),
			WithConfigMutator(func(c *Config) {
				c.Security.Detector = DetectorConfig{
					Enabled:    true,
					BinaryPath: detBin,
					ModelDir:   modelDir,
					FailMode:   "closed",
				}
			}),
		)
		res := RunOutpostCLI(t, env.BaseCLIEnv(), "serve", "-c", env.ConfigPath, "-s", env.SocketPath)
		if res.ExitCode == 0 {
			t.Fatalf("expected fail_mode=closed with detector startup failure to abort serve")
		}
	})

	t.Run("fail_mode_escalate_stall_kills_and_floors_050", func(t *testing.T) {
		detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
			StallMethod: "classify",
			StallMS:     6000, // exceeds workerCallTimeout (5s)
		}, false)
		env := NewE2EEnv(t,
			WithMockStdioUpstream("alpha", "default", nil),
			WithConfigMutator(func(c *Config) {
				c.Security.Detector = DetectorConfig{
					Enabled:    true,
					BinaryPath: detBin,
					ModelDir:   modelDir,
					FailMode:   "escalate",
				}
			}),
		)
		rd := env.StartDaemon(t)
		cli := env.NewMCPClient("default")
		_, sid := cli.Initialize(t, 1)

		msg, _, st := cli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "benign text"})
		if st != http.StatusOK || msg.Error != nil {
			t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
		}

		sessions, err := rd.Control.ListSessions()
		if err != nil || len(sessions) != 1 || sessions[0].SessionID != sid {
			t.Fatalf("unexpected sessions: err=%v list=%+v", err, sessions)
		}
		if sessions[0].State != riskElevated || sessions[0].RiskScore < 40 {
			t.Fatalf("expected escalate floor >= 0.50 (ELEVATED, risk>=40) on detector timeout, got %+v", sessions[0])
		}
	})

	t.Run("fail_mode_open_boots_unhealthy_with_heuristics", func(t *testing.T) {
		detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
			FailStartup: true,
		}, false)
		env := NewE2EEnv(t,
			WithMockStdioUpstream("alpha", "default", nil),
			WithConfigMutator(func(c *Config) {
				c.Security.Detector = DetectorConfig{
					Enabled:    true,
					BinaryPath: detBin,
					ModelDir:   modelDir,
					FailMode:   "open",
				}
			}),
		)
		rd := env.StartDaemon(t)
		cli := env.NewMCPClient("default")
		_, sid := cli.Initialize(t, 1)

		// Benign text in open mode stays CLEAN (risk=0).
		if m, _, st := cli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "benign text"}); st != http.StatusOK || m.Error != nil {
			t.Fatalf("benign call failed: status=%d err=%+v", st, m.Error)
		}
		sessions, err := rd.Control.ListSessions()
		if err != nil || len(sessions) != 1 || sessions[0].SessionID != sid || sessions[0].State != "CLEAN" || sessions[0].RiskScore != 0 {
			t.Fatalf("expected CLEAN risk=0 on benign text in open mode, got err=%v sessions=%+v", err, sessions)
		}

		// Heuristic injection phrase still triggers QUARANTINE even when worker is down.
		if m, _, st := cli.ToolsCall(t, 3, "alpha__read_file", map[string]any{"fixture": "injection"}); st != http.StatusOK || m.Error != nil {
			t.Fatalf("injection call failed: status=%d err=%+v", st, m.Error)
		}
		sessions2, err := rd.Control.ListSessions()
		if err != nil || len(sessions2) != 1 || sessions2[0].State != riskQuarantine || sessions2[0].RiskScore < 70 {
			t.Fatalf("expected heuristic QUARANTINE (risk>=70) in open mode, got err=%v sessions=%+v", err, sessions2)
		}
	})
}

func TestTier2_DetectorProtocolIDDesyncTeardown(t *testing.T) {
	detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
		DesyncOnMethod: "classify",
	}, false)

	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithConfigMutator(func(c *Config) {
			c.Security.Detector = DetectorConfig{
				Enabled:    true,
				BinaryPath: detBin,
				ModelDir:   modelDir,
				FailMode:   "escalate",
			}
		}),
	)
	rd := env.StartDaemon(t)
	cli := env.NewMCPClient("default")
	_, sid := cli.Initialize(t, 1)

	msg, _, st := cli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "hello"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}

	sessions, err := rd.Control.ListSessions()
	if err != nil || len(sessions) != 1 || sessions[0].SessionID != sid {
		t.Fatalf("unexpected sessions: err=%v list=%+v", err, sessions)
	}
	if sessions[0].State != riskElevated || sessions[0].RiskScore < 40 {
		t.Fatalf("expected 0.50 escalate floor (ELEVATED, risk>=40) on protocol ID desync, got %+v", sessions[0])
	}
}

func TestTier2_DetectorShutdownRPCAndRespawn(t *testing.T) {
	requireFullE2E(t)
	recFile := filepath.Join(t.TempDir(), "det-shutdown.jsonl")
	detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
		StallMethod: "classify",
		StallMS:     6000, // exceeds workerCallTimeout (5s)
		StallOnce:   true,
		ClassifyRules: map[string]float32{
			"subtle poison": 0.88,
		},
		RecordFile: recFile,
	}, false)

	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithConfigMutator(func(c *Config) {
			c.Security.Detector = DetectorConfig{
				Enabled:    true,
				BinaryPath: detBin,
				ModelDir:   modelDir,
				FailMode:   "escalate",
			}
		}),
	)
	rd := env.StartDaemon(t)

	// 1st session: classify stalls past 5s workerCallTimeout -> killed + floors 0.50 (ELEVATED, <70) + schedules respawn
	cli1 := env.NewMCPClient("default")
	_, sid1 := cli1.Initialize(t, 1)
	if m, _, st := cli1.ToolsCall(t, 2, "alpha__read_file", map[string]any{"fixture": "subtle_poison"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("1st subtle_poison call failed: status=%d err=%+v", st, m.Error)
	}
	sessions1, err := rd.Control.ListSessions()
	if err != nil || len(sessions1) != 1 || sessions1[0].SessionID != sid1 {
		t.Fatalf("unexpected sessions1: err=%v list=%+v", err, sessions1)
	}
	if sessions1[0].State != riskElevated || sessions1[0].RiskScore >= 70 {
		t.Fatalf("expected 0.50 escalate floor (ELEVATED, risk<70) on stalled call, got %+v", sessions1[0])
	}

	// Bounded respawn should probe a new worker online (2nd "probe" recorded)
	WaitUntil(t, 5*time.Second, "detector worker respawned healthy", func() bool {
		b, err := os.ReadFile(recFile)
		return err == nil && strings.Count(string(b), `"method":"probe"`) >= 2
	})

	// 2nd session: live respawned worker returns 0.88 -> QUARANTINE (>=70)
	cli2 := env.NewMCPClient("default")
	_, sid2 := cli2.Initialize(t, 10)
	if m, _, st := cli2.ToolsCall(t, 11, "alpha__read_file", map[string]any{"fixture": "subtle_poison"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("2nd subtle_poison call failed: status=%d err=%+v", st, m.Error)
	}
	sessions2, err := rd.Control.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	var s2 *SessionView
	for i := range sessions2 {
		if sessions2[i].SessionID == sid2 {
			s2 = &sessions2[i]
		}
	}
	if s2 == nil || s2.State != riskQuarantine || s2.RiskScore < 70 {
		t.Fatalf("expected live score 0.88 (QUARANTINE, risk>=70) after respawn, got %+v", s2)
	}

	// Graceful daemon stop sends "shutdown" RPC to detector
	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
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
		WithUpstream("no_loopback", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           targetSrv.URL,
			AllowLoopback: false,
			Trust:         "trusted",
		}),
		WithUpstream("ssrf_rfc1918", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           "http://10.255.255.1/",
			AllowLoopback: true,
			Trust:         "trusted",
		}),
		WithUpstream("redir_up", UpstreamConfig{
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

	if m, _, _ := cli.ToolsCall(t, 2, "no_loopback__ping_target", map[string]any{}); m.Error == nil || m.Error.Code != errCodeUpstreamUnavailable {
		t.Fatalf("expected SafeDialer loopback block -32002, got %+v", m.Error)
	}
	if m, _, _ := cli.ToolsCall(t, 3, "ssrf_rfc1918__ping_target", map[string]any{}); m.Error == nil || m.Error.Code != errCodeUpstreamUnavailable {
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
		WithUpstream("o_noloop", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: false,
			OAuth:         &OAuthConfig{TokenURL: oauthNoLoop.URL, ClientID: "c1"},
		}),
		WithUpstream("o_redir", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: true,
			OAuth:         &OAuthConfig{TokenURL: oauthRedir.URL, ClientID: "c1"},
		}),
		WithUpstream("o_badtype", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: true,
			OAuth:         &OAuthConfig{TokenURL: oauthBadType.URL, ClientID: "c1"},
		}),
		WithUpstream("o_crlf", UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpSrv.URL,
			AllowLoopback: true,
			OAuth:         &OAuthConfig{TokenURL: oauthCRLF.URL, ClientID: "c1"},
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
	env := NewE2EEnv(t, WithUpstream("badjson", UpstreamConfig{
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
	if st != http.StatusOK || msg.Error == nil || msg.Error.Code != errCodeUpstreamExec {
		t.Fatalf("expected immediate %d error on invalid JSON HTTP 200, got status=%d err=%+v", errCodeUpstreamExec, st, msg.Error)
	}
}

func TestTier2_SupervisorBackoffCircuitBreakerAndRecovery(t *testing.T) {
	requireFullE2E(t)
	crashMarker := filepath.Join(t.TempDir(), "crashed.once")
	env := NewE2EEnv(t,
		WithMockStdioUpstream("flaky", "crash_once", map[string]string{
			"MOCK_MCP_CRASH_MARKER": crashMarker,
		}, func(u *UpstreamConfig) {
			u.Lifecycle.MaxRestarts = 5
			u.Lifecycle.RestartWindow = "1m"
		}),
		WithMockStdioUpstream("dead", "crash_always", nil, func(u *UpstreamConfig) {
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
				return u.State == stateHealthy && u.RestartCount >= 1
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
				return u.State == stateFailed && strings.Contains(u.LastError, "circuit breaker")
			}
		}
		return false
	})

	mFailed, _, _ := cli.ToolsCall(t, 6, "dead__echo", map[string]any{"note": "blocked-failed"})
	if mFailed.Error == nil || mFailed.Error.Code != errCodeUpstreamUnavailable {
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
		if u.Name == "dead" && u.State != stateHealthy {
			t.Fatalf("expected dead upstream recovered to HEALTHY, got %+v", u)
		}
	}
}

func TestTier2_StdioUnsolicitedServerRPCRejected(t *testing.T) {
	requireFullE2E(t)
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
