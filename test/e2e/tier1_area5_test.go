package e2e_test

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestTier1_DetectorSidecarClassifyHealthyAndScore(t *testing.T) {
	recFile := filepath.Join(t.TempDir(), "det-record.jsonl")
	detBin, modelDir, _ := SetupMockDetector(t, MockDetectorMode{
		ClassifyRules: map[string]float32{
			"subtle poison": 0.85,
		},
		RecordFile: recFile,
	}, false)

	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithConfigMutator(func(c *config.Config) {
			c.Security.Detector = config.DetectorConfig{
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
	if sessions[0].State != string(core.RiskQuarantine) || sessions[0].RiskScore < 70 {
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
		WithMockStdioUpstream("conf_src", "default", nil, func(u *config.UpstreamConfig) {
			u.Sensitivity = "confidential"
		}),
		WithMockStdioUpstream("sink", "default", nil),
		WithConfigMutator(func(c *config.Config) {
			c.Security.Detector = config.DetectorConfig{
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
	chSusp := make(chan core.JSONRPCMessage, 1)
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
	if mBlk.Error == nil || mBlk.Error.Code != core.ErrCodeTaintExfil {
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
		WithUpstream("ujson", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           jsonSrv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
		}),
		WithUpstream("usse", config.UpstreamConfig{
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
	env := NewE2EEnv(t, WithUpstream("beta", config.UpstreamConfig{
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
		WithUpstream("up_cc", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpCC.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			OAuth: &config.OAuthConfig{
				TokenURL:     oauthCC.URL,
				ClientID:     "cid-cc",
				ClientSecret: "secret://oauth_sec",
				Resource:     "https://mcp.example",
				Scopes:       []string{"read"},
				GrantType:    "client_credentials",
			},
		}),
		WithUpstream("up_te", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           mcpTE.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			OAuth: &config.OAuthConfig{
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
		WithMockStdioUpstream("eager_up", "default", nil, func(u *config.UpstreamConfig) {
			u.Lifecycle.Mode = "eager"
		}),
		WithMockStdioUpstream("lazy_up", "default", nil, func(u *config.UpstreamConfig) {
			u.Lifecycle.Mode = "on_demand"
		}),
	)
	rd := env.StartDaemon(t)

	ups, err := rd.Control.Upstreams()
	if err != nil {
		t.Fatalf("Upstreams: %v", err)
	}
	byName := make(map[string]core.UpstreamState)
	pids := make(map[string]int)
	for _, u := range ups {
		byName[u.Name] = u.State
		pids[u.Name] = u.PID
	}
	if byName["eager_up"] != core.StateHealthy || pids["eager_up"] <= 0 {
		t.Fatalf("expected eager_up HEALTHY with PID>0, got state=%s pid=%d", byName["eager_up"], pids["eager_up"])
	}
	if byName["lazy_up"] != core.StateStopped || pids["lazy_up"] != 0 {
		t.Fatalf("expected lazy_up STOPPED with PID=0, got state=%s pid=%d", byName["lazy_up"], pids["lazy_up"])
	}

	cli := env.NewMCPClient("default")
	cli.Initialize(t, 1)
	if m, _, st := cli.ToolsCall(t, 2, "lazy_up__echo", map[string]any{"note": "wake"}); st != http.StatusOK || m.Error != nil {
		t.Fatalf("lazy_up call failed: status=%d err=%+v", st, m.Error)
	}

	ups2, _ := rd.Control.Upstreams()
	for _, u := range ups2 {
		if u.Name == "lazy_up" && (u.State != core.StateHealthy || u.PID <= 0) {
			t.Fatalf("expected lazy_up HEALTHY after call, got %+v", u)
		}
	}

	if err := rd.Control.UpstreamAction("lazy_up", "stop"); err != nil {
		t.Fatalf("UpstreamAction(lazy_up, stop): %v", err)
	}
	ups3, _ := rd.Control.Upstreams()
	for _, u := range ups3 {
		if u.Name == "lazy_up" && u.State != core.StateStopped {
			t.Fatalf("expected lazy_up STOPPED after stop, got %+v", u)
		}
	}
}

func TestTier1_StreamableHTTPmTLS(t *testing.T) {
	mtls := GenerateTestMTLS(t, t.TempDir())
	srv := StartMockHTTPMCPServer(t, MockHTTPMCPConfig{
		TLS:        true,
		ServerCert: &mtls.ServerCert,
		ClientCA:   mtls.CAPool,
		Tools:      []MCPToolInfo{{Name: "secure_op", Description: "mTLS tool", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})

	env := NewE2EEnv(t,
		WithUpstream("mtls_ok", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           srv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			TLS: config.TLSConfig{
				CAFile:     mtls.CAPath,
				ClientCert: mtls.ClientCertPath,
				ClientKey:  mtls.ClientKeyPath,
			},
		}),
		WithUpstream("mtls_nocert", config.UpstreamConfig{
			Transport:     "streamable_http",
			URL:           srv.URL,
			AllowLoopback: true,
			Trust:         "trusted",
			TLS: config.TLSConfig{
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
	if mFail.Error == nil || mFail.Error.Code != core.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected -32002 without mTLS client cert, got %+v", mFail.Error)
	}
}
