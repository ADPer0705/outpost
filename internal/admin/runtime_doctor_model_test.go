package admin_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/tofu"
)

func TestInitTOTPAndTOTPStatus(t *testing.T) {
	env := newTestAdminEnv(t)

	configured, err := env.Svc.TOTPStatus()
	if err != nil || configured {
		t.Fatalf("initial TOTPStatus = (%v, %v), want (false, nil)", configured, err)
	}

	for _, blank := range []string{"", "   "} {
		if _, err := env.Svc.InitTOTP(blank, false, true); err == nil ||
			!strings.Contains(err.Error(), "account label must not be empty") {
			t.Fatalf("InitTOTP(%q) expected empty account error, got %v", blank, err)
		}
	}

	res, err := env.Svc.InitTOTP("admin", false, true)
	if err != nil {
		t.Fatalf("InitTOTP(admin): %v", err)
	}
	if res.Status != "initialized" || res.Account != "admin" || len(res.Secret) != 32 ||
		!strings.HasPrefix(res.OTPAuthURI, "otpauth://totp/Outpost:admin?") {
		t.Fatalf("unexpected TOTPProvisionResult: %+v", res)
	}

	configured, err = env.Svc.TOTPStatus()
	if err != nil || !configured {
		t.Fatalf("TOTPStatus after init = (%v, %v), want (true, nil)", configured, err)
	}

	// Verify stored under __outpost_totp_secret and hidden from ListSecrets.
	vault, _, err := env.Svc.OpenVault()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := vault.List()
	if err != nil || len(keys) != 1 || keys[0] != hitl.VaultTOTPKey {
		t.Fatalf("expected vault key %q, got %v (err=%v)", hitl.VaultTOTPKey, keys, err)
	}
	if entries, err := env.Svc.ListSecrets(); err != nil || len(entries) != 0 {
		t.Fatalf("expected __outpost_totp_secret hidden from ListSecrets, got (%+v, %v)", entries, err)
	}

	// Duplicate without force fails; force rotates.
	if _, err := env.Svc.InitTOTP("admin", false, true); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate InitTOTP error, got %v", err)
	}
	rotRes, err := env.Svc.InitTOTP("ops", true, true)
	if err != nil || rotRes.Secret == res.Secret || !strings.HasPrefix(rotRes.OTPAuthURI, "otpauth://totp/Outpost:ops?") {
		t.Fatalf("InitTOTP(force) = (%+v, %v)", rotRes, err)
	}
}

func TestTOFUGraphLiveAndOfflineFallback(t *testing.T) {
	env := newTestAdminEnv(t)

	// Populate offline TOFU store.
	st, err := env.Svc.OpenOfflineTOFUStore()
	if err != nil {
		t.Fatalf("OpenOfflineTOFUStore: %v", err)
	}
	if _, err := st.VerifyOrPin(tofu.PinInput{
		Upstream:    "srv_b",
		Tool:        "t2",
		Description: "desc",
		InputSchema: json.RawMessage(`{"type":"object"}`),
		Tier:        core.Tier0Read,
	}); err != nil {
		t.Fatalf("VerifyOrPin: %v", err)
	}
	if _, err := st.VerifyOrPin(tofu.PinInput{
		Upstream:    "srv_a",
		Tool:        "t1",
		Description: "desc",
		InputSchema: json.RawMessage(`{"type":"object"}`),
		Tier:        core.Tier1Write,
	}); err != nil {
		t.Fatalf("VerifyOrPin: %v", err)
	}

	// Offline ListTOFU + Revoke + Approve + Reset.
	res, err := env.Svc.ListTOFU()
	if err != nil || res.Live || res.Tampered || len(res.Pins) != 2 ||
		res.Pins[0].Upstream != "srv_a" || res.Pins[1].Upstream != "srv_b" {
		t.Fatalf("ListTOFU offline = (%+v, %v)", res, err)
	}
	if err := env.Svc.RevokeTOFU("srv_a__t1"); err != nil {
		t.Fatalf("RevokeTOFU offline: %v", err)
	}
	if err := env.Svc.ApproveTOFU("srv_a__t1"); err != nil {
		t.Fatalf("ApproveTOFU offline: %v", err)
	}
	if err := env.Svc.ResetTOFU("srv_b"); err != nil {
		t.Fatalf("ResetTOFU offline: %v", err)
	}
	resAfter, err := env.Svc.ListTOFU()
	if err != nil || len(resAfter.Pins) != 1 || resAfter.Pins[0].Upstream != "srv_a" {
		t.Fatalf("ListTOFU after offline reset = (%+v, %v)", resAfter, err)
	}

	// Explicit socket does NOT fall back when unreachable.
	explicitSvc := admin.NewService(env.ConfigPath, env.SocketPath, true, "1.0.0")
	if _, err := explicitSvc.ListTOFU(); err == nil {
		t.Fatal("expected ExplicitSocket ListTOFU to fail when daemon offline")
	}

	// Live mock control server.
	ctrl := &mockControl{
		tofuPins: []control.TOFUPin{
			{Upstream: "live_srv", Tool: "run", Status: "quarantined", CanonicalHash: "h1"},
		},
		tofuTamper: true,
	}
	startMockControl(t, env.SocketPath, ctrl)

	liveRes, err := env.Svc.ListTOFU()
	if err != nil || !liveRes.Live || !liveRes.Tampered || len(liveRes.Pins) != 1 || liveRes.Pins[0].Upstream != "live_srv" {
		t.Fatalf("ListTOFU live = (%+v, %v)", liveRes, err)
	}
}

func TestAuditTailVerifyChainAndOverviewStats(t *testing.T) {
	env := newTestAdminEnv(t)
	cfg := mustLoadConfig(t, env.ConfigPath)

	// Write signed audit events via audit.Logger so VerifyChain and TailAuditFile both exercise real files.
	signer, err := audit.LoadOrCreateSigner(
		config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath),
		config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath),
	)
	if err != nil {
		t.Fatalf("LoadOrCreateSigner: %v", err)
	}
	logger, err := audit.NewSignedLogger(cfg.Observability.AuditLog, signer)
	if err != nil {
		t.Fatalf("audit.NewSignedLogger: %v", err)
	}
	events := []audit.Event{
		{TraceID: "t1", ClientID: "c1", Method: "tools/call", Upstream: "u", Tool: "a", Verdict: "ALLOW", DurationMs: 10},
		{TraceID: "t2", ClientID: "c1", Method: "tools/call", Upstream: "u", Tool: "b", Verdict: "DENY", DurationMs: 30, Mutations: []string{"dlp_redacted"}},
		{TraceID: "t3", ClientID: "c1", Method: "tools/call", Upstream: "u", Tool: "c", Verdict: "SUSPEND", DurationMs: 20},
		{TraceID: "t4", ClientID: "c1", Method: "tools/call", Upstream: "u", Tool: "d", Verdict: "ERROR", DurationMs: 40, Mutations: []string{"sanitized"}},
	}
	for _, ev := range events {
		logger.Record(ev)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close: %v", err)
	}

	// TailAuditFile returns trailing N lines.
	tail, err := env.Svc.TailAuditFile(2)
	if err != nil || len(tail) != 2 || tail[0].TraceID != "t3" || tail[1].TraceID != "t4" {
		t.Fatalf("TailAuditFile(2) = (%+v, %v)", tail, err)
	}

	// VerifyAuditChain succeeds on valid chain.
	vRes, err := env.Svc.VerifyAuditChain("", "")
	if err != nil || !vRes.Valid || vRes.Empty || vRes.VerifiedEvents != 4 {
		t.Fatalf("VerifyAuditChain valid = (%+v, %v)", vRes, err)
	}

	// Overview offline computes real verdict counts, MutatedCount, and median latency ((20+30)/2 = 25).
	ov, err := env.Svc.Overview(context.Background())
	if err != nil {
		t.Fatalf("Overview offline: %v", err)
	}
	if !ov.Initialized || ov.DaemonOnline || ov.AuditStats.TotalEvents != 4 ||
		ov.AuditStats.AllowCount != 1 || ov.AuditStats.DenyCount != 1 ||
		ov.AuditStats.SuspendCount != 1 || ov.AuditStats.ErrorCount != 1 ||
		ov.AuditStats.MutatedCount != 2 || ov.AuditStats.MedianLatencyMs != 25 {
		t.Fatalf("unexpected Overview AuditStats: %+v", ov.AuditStats)
	}

	// Tamper audit log -> VerifyAuditChain returns Valid: false.
	rawAudit, err := os.ReadFile(cfg.Observability.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(rawAudit), `"t2"`, `"tX"`, 1)
	if err := os.WriteFile(cfg.Observability.AuditLog, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	vBad, err := env.Svc.VerifyAuditChain("", "")
	if err != nil || vBad.Valid || vBad.Error == "" {
		t.Fatalf("VerifyAuditChain tampered = (%+v, %v)", vBad, err)
	}

	// Overview broken YAML recovery still sets Initialized: true and ConfigError.
	if err := os.WriteFile(env.ConfigPath, []byte("not_valid_field: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ovBroken, err := env.Svc.Overview(context.Background())
	if err != nil || !ovBroken.Initialized || ovBroken.ConfigError == "" {
		t.Fatalf("Overview broken YAML = (%+v, %v)", ovBroken, err)
	}
}

func TestDoctorWaiversScanMCPJSONAndModel(t *testing.T) {
	env := newTestAdminEnv(t)

	// Add an unsandboxed stdio upstream (waivable UNSANDBOXED_STDIO) with strict_audit_boot=false.
	cfg := mustLoadConfig(t, env.ConfigPath)
	cfg.Security.StrictAuditBoot = false
	cfg.Upstreams["host_tool"] = config.UpstreamConfig{
		Transport:   "stdio",
		Command:     "/bin/true",
		Trust:       "trusted",
		Sensitivity: "internal",
		Sandbox:     config.SandboxConfig{Enabled: false},
	}
	mustSaveConfig(t, env.ConfigPath, cfg)

	mcpPath := filepath.Join(env.RootDir, "mcp.json")
	mcpBytes := []byte(`{"mcpServers":{"raw":{"command":"npx","args":["-y","pkg"]}}}`)
	if err := os.WriteFile(mcpPath, mcpBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// ScanMCPJSON via path and via bytes.
	fPath, err := env.Svc.ScanMCPJSON(mcpPath, nil)
	if err != nil || len(fPath) == 0 {
		t.Fatalf("ScanMCPJSON(path) = (%+v, %v)", fPath, err)
	}
	fBytes, err := env.Svc.ScanMCPJSON("", mcpBytes)
	if err != nil || len(fBytes) != len(fPath) {
		t.Fatalf("ScanMCPJSON(bytes) = (%+v, %v)", fBytes, err)
	}
	if _, err := env.Svc.ScanMCPJSON("", []byte(`{bad json`)); err == nil {
		t.Fatal("expected ScanMCPJSON malformed JSON to return error")
	}

	// RunDoctor propagates malformed mcp.json error rather than swallowing into Healthy: false.
	if _, err := env.Svc.RunDoctor(context.Background(), admin.DoctorOptions{
		Security:       true,
		MCPJSONContent: []byte(`{bad json`),
	}); err == nil {
		t.Fatal("expected RunDoctor to propagate ScanMCPJSON error")
	}

	// RunDoctor finds CRITICAL UNSANDBOXED_STDIO + HIGH UNPROXIED_MCP_STDIO.
	docRes, err := env.Svc.RunDoctor(context.Background(), admin.DoctorOptions{
		Config:      true,
		Security:    true,
		MCPJSONPath: mcpPath,
	})
	if err != nil || docRes.Healthy || docRes.Summary.Critical == 0 || docRes.Summary.High == 0 {
		t.Fatalf("RunDoctor initial = (%+v, %v)", docRes, err)
	}

	// AddAcceptedRisk validation: reject non-waivable, wildcard target, empty reason.
	if _, err := env.Svc.AddAcceptedRisk(config.AcceptedRiskConfig{
		Code: preflight.CodePlaintextSecret, Target: "upstreams.host_tool", Reason: "nope",
	}, true); err == nil {
		t.Fatal("expected non-waivable code rejected")
	}
	if _, err := env.Svc.AddAcceptedRisk(config.AcceptedRiskConfig{
		Code: preflight.CodeUnsandboxedStdio, Target: "upstreams.*", Reason: "nope",
	}, true); err == nil {
		t.Fatal("expected wildcard target rejected")
	}
	if _, err := env.Svc.AddAcceptedRisk(config.AcceptedRiskConfig{
		Code: preflight.CodeUnsandboxedStdio, Target: "upstreams.host_tool", Reason: "   ",
	}, true); err == nil {
		t.Fatal("expected empty reason rejected")
	}

	// Valid waiver (lowercase code normalized to uppercase) waives CRITICAL finding.
	if _, err := env.Svc.AddAcceptedRisk(config.AcceptedRiskConfig{
		Code:   strings.ToLower(preflight.CodeUnsandboxedStdio),
		Target: "upstreams.host_tool",
		Reason: "approved for test",
	}, true); err != nil {
		t.Fatalf("AddAcceptedRisk: %v", err)
	}

	docWaived, err := env.Svc.RunDoctor(context.Background(), admin.DoctorOptions{
		Config:   true,
		Security: true,
	})
	if err != nil || !docWaived.Healthy || docWaived.Summary.Critical != 0 || docWaived.Summary.Accepted == 0 {
		t.Fatalf("RunDoctor after waiver = (%+v, %v)", docWaived, err)
	}

	if _, err := env.Svc.RemoveAcceptedRisk(preflight.CodeUnsandboxedStdio, "upstreams.host_tool", true); err != nil {
		t.Fatalf("RemoveAcceptedRisk: %v", err)
	}

	// ModelStatus & PullModel via PullModelFn stub.
	t.Setenv("XDG_CACHE_HOME", filepath.Join(env.RootDir, "empty-cache"))
	st, err := env.Svc.ModelStatus()
	if err != nil || st.ID != detector.DefaultModel || st.Installed {
		t.Fatalf("ModelStatus uninstalled = (%+v, %v)", st, err)
	}

	env.Svc.PullModelFn = func(_ context.Context, progress func(string, int64, int64)) (detector.Resolved, error) {
		progress("model.safetensors", 100, 100)
		return detector.Resolved{
			Model: detector.PinnedModel(),
			Dir:   "/tmp/fake-model",
		}, nil
	}
	var gotFile string
	pulled, err := env.Svc.PullModel(context.Background(), func(file string, w, tot int64) {
		gotFile = file
	})
	if err != nil || pulled.Dir != "/tmp/fake-model" || gotFile != "model.safetensors" {
		t.Fatalf("PullModel stub = (%+v, %q, %v)", pulled, gotFile, err)
	}
}
