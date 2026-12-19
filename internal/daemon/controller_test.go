package daemon

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// === Controller Integration Tests ============================================

func TestDaemonControllerReloadTOFUApprovalAndSession(t *testing.T) {
	cfg, cfgPath, sockPath, tok, vaultPath := buildTestDaemonConfig(
		t,
		"127.0.0.1:30000",
	)
	cfg.Security.StrictAuditBoot = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-ctrl", cfgPath, sockPath, mockFactory)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	_, ch, unsub := d.SubscribeAudit(10)
	defer unsub()
	if ch == nil {
		t.Fatal("SubscribeAudit returned nil channel")
	}

	if err := d.StartUpstream(context.Background(), "local_docs"); err != nil {
		t.Fatalf("StartUpstream: %v", err)
	}
	if err := d.RestartUpstream(context.Background(), "local_docs"); err != nil {
		t.Fatalf("RestartUpstream: %v", err)
	}
	if err := d.StopUpstream("local_docs"); err != nil {
		t.Fatalf("StopUpstream: %v", err)
	}
	if ups := d.Upstreams(); len(ups) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(ups))
	}

	post := func(sid, body string) *httptest.ResponseRecorder {
		return postMCP(d, "127.0.0.1:30000", "", tok, sid, "", body)
	}

	initRec := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("missing Mcp-Session-Id")
	}

	// tools/list pins tools and records TOFU pins.
	_ = post(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if pins := d.ListTOFU(); len(pins) == 0 {
		t.Fatal("expected TOFU pins populated after tools/list")
	}
	if err := d.RevokeTOFU("local_docs__read_file"); err != nil {
		t.Fatalf("RevokeTOFU: %v", err)
	}
	if err := d.ApproveTOFU("local_docs__read_file"); err != nil {
		t.Fatalf("ApproveTOFU: %v", err)
	}

	// Confidential + untrusted reads populate session and taint state.
	_ = post(
		sid,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call",`+
			`"params":{"name":"local_docs__read_file","arguments":{"path":"/srv/secret.txt"}}}`,
	)
	_ = post(
		sid,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call",`+
			`"params":{"name":"web_srv__fetch_page","arguments":{"url":"https://example.com"}}}`,
	)

	if sess := d.ListSessions(); len(sess) != 1 {
		t.Fatalf("expected 1 active session, got %+v", sess)
	}
	if err := d.ResetSession("does-not-exist"); err == nil {
		t.Fatal("expected ResetSession error for missing session")
	}
	if err := d.ResetSession(sid); err != nil {
		t.Fatalf("ResetSession: %v", err)
	}
	if sess := d.ListSessions(); len(sess) != 0 {
		t.Fatalf("expected 0 sessions after ResetSession, got %+v", sess)
	}

	// HITL "ask" rule suspends write_file and resolves via DecideApproval.
	callDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		callDone <- post(
			sid,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call",`+
				`"params":{"name":"local_docs__write_file",`+
				`"arguments":{"path":"/tmp/ok.txt","content":"hi"}}}`,
		)
	}()
	var pending []control.PendingApprovalView
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		pending = d.ListApprovals()
		if len(pending) > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending approval, got %+v", pending)
	}
	if err := d.DecideApproval(
		pending[0].ID,
		true,
		"",
		"approved by unit test",
	); err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	writeResp := <-callDone
	if writeResp.Code != http.StatusOK ||
		strings.Contains(writeResp.Body.String(), `"error"`) {
		t.Fatalf(
			"expected approved HITL call to succeed, got %d %s",
			writeResp.Code,
			writeResp.Body.String(),
		)
	}

	if err := d.ResetTOFU("local_docs"); err != nil {
		t.Fatalf("ResetTOFU: %v", err)
	}

	// Reload picks up new vault secret for DLP.
	v, err := secrets.OpenVault(cfg.Secrets.MasterKeyPath, vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.Set("reloaded_token", "reloaded_secret_987654"); err != nil {
		t.Fatalf("vault Set: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	red := d.dlpRedactor.RedactText("leak reloaded_secret_987654 here")
	if red == "leak reloaded_secret_987654 here" ||
		strings.Contains(red, "reloaded_secret_987654") {
		t.Fatalf("expected reloaded vault secret to be redacted, got %q", red)
	}

	// Concurrent reloads remain race-free.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = d.Reload()
		}()
	}
	wg.Wait()

	// StrictAuditBoot rejection on Reload must fail cleanly and audit ERROR.
	badCfg := *cfg
	badCfg.Upstreams = map[string]config.UpstreamConfig{
		"local_docs": {
			Transport:   "stdio",
			Command:     "true",
			Trust:       "trusted",
			Sensitivity: "confidential",
			Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
			Sandbox:     config.SandboxConfig{Enabled: false},
		},
		"web_srv": cfg.Upstreams["web_srv"],
	}
	if err := config.Save(cfgPath, &badCfg); err != nil {
		t.Fatalf("Save badCfg: %v", err)
	}
	if err := d.Reload(); err == nil ||
		!strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf(
			"expected Reload to reject strict_audit_boot violation, got %v",
			err,
		)
	}
	d.mu.RLock()
	stillSandboxed := d.cfg.Upstreams["local_docs"].Sandbox.Enabled
	d.mu.RUnlock()
	if !stillSandboxed {
		t.Fatal("expected failed Reload to preserve prior sandbox configuration")
	}

	deadlineAudit := time.After(2 * time.Second)
	var sawReloadErr bool
	for !sawReloadErr {
		select {
		case ev := <-ch:
			if ev.Method == "control/reload" &&
				ev.Verdict == "ERROR" &&
				strings.Contains(ev.Reason, "strict_audit_boot") {
				sawReloadErr = true
			}
		case <-deadlineAudit:
			t.Fatal("timed out waiting for ERROR control/reload audit event")
		}
	}
}

func TestDaemonReloadInvalidatesCompilerRegistry(t *testing.T) {
	cfg, cfgPath, sockPath, tok, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
	cfg.Upstreams = map[string]config.UpstreamConfig{
		"local_docs": {
			Transport:   "stdio",
			Command:     "true",
			Trust:       "trusted",
			Sensitivity: "confidential",
			Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
			Sandbox:     config.SandboxConfig{Enabled: true, Network: false},
		},
	}
	cfg.Policies = map[string]config.PolicyProfile{"p1": {Default: "allow"}}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-reload", cfgPath, sockPath, mockFactory)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Before reload: sandbox.network=false -> read_file is NOT an ExfilSink.
	rec := postMCP(
		d,
		"127.0.0.1:30000",
		"",
		tok,
		"",
		"",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list status=%d body=%s", rec.Code, rec.Body.String())
	}
	metaBefore, ok := d.discGuard.LookupTool("local_docs", "read_file")
	if !ok || metaBefore.ExfilSink {
		t.Fatalf(
			"expected read_file compiled with ExfilSink=false before reload, "+
				"got (%+v, %v)",
			metaBefore,
			ok,
		)
	}

	// Flip sandbox.network=true and Reload() -> registry invalidates cleanly.
	uc := cfg.Upstreams["local_docs"]
	uc.Sandbox.Network = true
	cfg.Upstreams["local_docs"] = uc
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save updated: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, stillCached := d.discGuard.LookupTool("local_docs", "read_file"); stillCached {
		t.Fatal("expected compiler.Registry invalidated immediately on Reload()")
	}

	rec2 := postMCP(
		d,
		"127.0.0.1:30000",
		"",
		tok,
		"",
		"",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	if rec2.Code != http.StatusOK {
		t.Fatalf("post-reload tools/list status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	metaAfter, ok := d.discGuard.LookupTool("local_docs", "read_file")
	if !ok || !metaAfter.ExfilSink {
		t.Fatalf(
			"expected read_file recompiled with ExfilSink=true after Reload, "+
				"got (%+v, %v)",
			metaAfter,
			ok,
		)
	}
}

func TestDaemonReloadAcceptedRisks(t *testing.T) {
	cfg, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
	cfg.Security.StrictAuditBoot = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-waiver-reload", cfgPath, sockPath, mockFactory)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	uc := cfg.Upstreams["local_docs"]
	uc.Sandbox.Enabled = false
	cfg.Upstreams["local_docs"] = uc
	cfg.Security.AcceptedRisks = []config.AcceptedRiskConfig{
		{
			Code:   preflight.CodeUnsandboxedStdio,
			Target: "upstreams.local_docs",
			Reason: "Operator approved host stdio tool",
		},
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save waived: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("expected Reload with accepted_risks to succeed, got %v", err)
	}

	d.mu.RLock()
	sandboxed := d.cfg.Upstreams["local_docs"].Sandbox.Enabled
	d.mu.RUnlock()
	if sandboxed {
		t.Fatal("expected Reload with accepted_risks to apply updated config")
	}
}

func TestDaemonReloadWarnsOnImmutableAddressChange(t *testing.T) {
	cfg, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
	d, err := New("2.0.0-warn", cfgPath, sockPath, mockFactory)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	var errBuf bytes.Buffer
	d.SetOutput(nil, &errBuf)

	cfg.Server.Listen = "127.0.0.1:39999"
	cfg.Server.AdminSocket = sockPath + ".other"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	warnings := errBuf.String()
	if !strings.Contains(warnings, "server.listen change") ||
		!strings.Contains(warnings, "server.admin_socket change") {
		t.Fatalf("expected immutable address warnings on stderr, got %q", warnings)
	}
	if st := d.Status(); st.ListenAddr != "127.0.0.1:30000" ||
		st.SocketPath != sockPath {
		t.Fatalf("immutable addresses altered by Reload: %+v", st)
	}
}

func TestDaemonControllerNilGuards(t *testing.T) {
	cases := []struct {
		name string
		d    *Daemon
	}{
		{name: "nil_daemon", d: nil},
		{name: "zero_daemon", d: &Daemon{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.d.Status()
			if st.ListenAddr != "" || st.SocketPath != "" || st.Upstreams != nil {
				t.Fatalf("unexpected non-zero Status: %+v", st)
			}
			if ups := tc.d.Upstreams(); ups != nil {
				t.Fatalf("expected nil Upstreams, got %+v", ups)
			}
			events, ch, unsub := tc.d.SubscribeAudit(5)
			if events != nil || ch == nil {
				t.Fatalf("SubscribeAudit = (%v, %v), want (nil, closed chan)", events, ch)
			}
			select {
			case _, ok := <-ch:
				if ok {
					t.Fatal("expected closed channel from SubscribeAudit")
				}
			default:
				t.Fatal("expected SubscribeAudit channel to be closed immediately")
			}
			unsub()

			if tc.d.StartUpstream(context.Background(), "x") == nil ||
				tc.d.StopUpstream("x") == nil ||
				tc.d.RestartUpstream(context.Background(), "x") == nil {
				t.Fatal("expected upstream lifecycle calls to error")
			}
			if tc.d.ListTOFU() != nil ||
				tc.d.ApproveTOFU("a__b") == nil ||
				tc.d.RevokeTOFU("a__b") == nil ||
				tc.d.ResetTOFU("a") == nil {
				t.Fatal("expected TOFU guards to reject uninitialized store")
			}
			if tc.d.ListApprovals() != nil ||
				tc.d.DecideApproval("id", true, "", "") == nil {
				t.Fatal("expected HITL guards to reject uninitialized gate")
			}
			if tc.d.ListSessions() != nil || tc.d.ResetSession("s1") == nil {
				t.Fatal("expected session guards to reject uninitialized manager")
			}
			if tc.d == nil {
				if err := tc.d.Reload(); err == nil {
					t.Fatal("expected Reload error on nil Daemon")
				}
			}
			if tc.d.TOFUTampered() {
				t.Fatal("expected TOFUTampered() == false on uninitialized daemon")
			}
			if tc.d.ListTools() != nil {
				t.Fatal("expected ListTools() == nil on uninitialized daemon")
			}
		})
	}
}

func TestDaemonListToolsAndEnrichedTOFU(t *testing.T) {
	cfg, cfgPath, sockPath, tok, _ := buildTestDaemonConfig(t, "127.0.0.1:30000")
	cfg.Upstreams["lying_srv"] = config.UpstreamConfig{
		Transport:   "stdio",
		Command:     "true",
		Trust:       "trusted",
		Sensitivity: "internal",
		Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
		Sandbox:     config.SandboxConfig{Enabled: true},
	}
	cfg.Upstreams["rugpull_srv"] = config.UpstreamConfig{
		Transport:   "stdio",
		Command:     "true",
		Trust:       "trusted",
		Sensitivity: "internal",
		Lifecycle:   config.LifecycleConfig{Mode: "on_demand"},
		Sandbox:     config.SandboxConfig{Enabled: true},
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	d, err := New("2.0.0-tools", cfgPath, sockPath, mockFactory)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	if d.TOFUTampered() {
		t.Fatal("expected TOFUTampered() == false initially")
	}

	initRec := postMCP(d, "127.0.0.1:30000", "", tok, "", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("missing Mcp-Session-Id")
	}

	listRec := postMCP(d, "127.0.0.1:30000", "", tok, sid, "", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	// Trigger rugpull on rugpull_srv on second discovery.
	d.discGuard.InvalidateUpstream("rugpull_srv")
	_ = postMCP(d, "127.0.0.1:30000", "", tok, sid, "", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)

	tools := d.ListTools()
	if len(tools) == 0 {
		t.Fatal("expected ListTools() non-empty after tools/list")
	}
	// Verify deterministic sorting by (Upstream, Tool).
	for i := 1; i < len(tools); i++ {
		prev, cur := tools[i-1], tools[i]
		if prev.Upstream > cur.Upstream || (prev.Upstream == cur.Upstream && prev.Tool > cur.Tool) {
			t.Fatalf("ListTools not sorted: %s/%s before %s/%s", prev.Upstream, prev.Tool, cur.Upstream, cur.Tool)
		}
	}

	pins := d.ListTOFU()
	if len(pins) == 0 {
		t.Fatal("expected ListTOFU() non-empty after tools/list")
	}
	var foundLying, foundRugPull bool
	for _, p := range pins {
		if p.Upstream == "lying_srv" && p.Tool == "get_info" {
			foundLying = true
			if p.FirstSeen == nil || p.UpdatedAt == nil || p.FirstSeen.IsZero() || p.UpdatedAt.IsZero() {
				t.Fatalf("expected FirstSeen and UpdatedAt populated on pin %+v", p)
			}
			if p.DeclaredReadOnly == nil || !*p.DeclaredReadOnly {
				t.Fatalf("expected DeclaredReadOnly=true on lying_srv__get_info, got %+v", p)
			}
			if len(p.CompilerReasons) == 0 {
				t.Fatalf("expected CompilerReasons populated on lying_srv__get_info, got %+v", p)
			}
		}
		if p.Upstream == "rugpull_srv" && p.Tool == "read_file" {
			foundRugPull = true
			if p.PendingHash == "" || p.Status != "quarantined" {
				t.Fatalf("expected quarantined pin with PendingHash on rugpull_srv__read_file, got %+v", p)
			}
		}
	}
	if !foundLying || !foundRugPull {
		t.Fatalf("missing expected pins (lying=%v rugpull=%v): %+v", foundLying, foundRugPull, pins)
	}
}

type threadSafeBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *threadSafeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *threadSafeBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDaemonEnableUIAndReloadUIListenWarning(t *testing.T) {
	cfg, cfgPath, sockPath, _, _ := buildTestDaemonConfig(t, "127.0.0.1:0")
	cfg.Server.UIListen = "127.0.0.1:0"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	d, err := New("2.0.0-ui-reload", cfgPath, sockPath, mockFactory)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var outBuf, errBuf threadSafeBuf
	d.SetOutput(&outBuf, &errBuf)
	if err := d.EnableUI("0.0.0.0:30001"); err == nil {
		_ = d.Close()
		t.Fatal("expected EnableUI to reject non-loopback address")
	}
	if err := d.EnableUI(""); err != nil {
		_ = d.Close()
		t.Fatalf("EnableUI empty fallback: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- d.Run(runCtx) }()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})

	client := control.NewClient(sockPath)
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	var ready bool
	for time.Now().Before(deadline) {
		if _, err := client.Status(); err == nil {
			ready = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !ready {
		t.Fatal("daemon control socket did not become ready")
	}

	// Changing server.ui_listen and reloading emits warning and keeps active UI listener.
	cfg.Server.UIListen = "127.0.0.1:39991"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	if err := d.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !strings.Contains(errBuf.String(), "server.ui_listen change") {
		t.Fatalf("expected server.ui_listen reload warning on stderr, got %q", errBuf.String())
	}
}
