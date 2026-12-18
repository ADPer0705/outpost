package multiplexer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/supervisor"
	"github.com/ADPer0705/outpost/internal/transport"
)

type fakeMCPServer struct {
	recvMu       sync.RWMutex
	closed       bool
	recvCh       chan json.RawMessage
	doneCh       chan error
	closeOnce    sync.Once
	injectSpoof  bool
	expireOnce   atomic.Bool
	tools        []map[string]any
	sentMu       sync.Mutex
	sentToServer []core.JSONRPCMessage
	serverRespCh chan core.JSONRPCMessage
}

func newFakeMCPServer() *fakeMCPServer {
	return &fakeMCPServer{
		recvCh:       make(chan json.RawMessage, 32),
		doneCh:       make(chan error, 1),
		serverRespCh: make(chan core.JSONRPCMessage, 8),
		tools: []map[string]any{
			{"name": "echo", "description": "allowed tool"},
			{"name": "secret_wipe", "description": "blocked tool"},
		},
	}
}

func (f *fakeMCPServer) Start(context.Context) error     { return nil }
func (f *fakeMCPServer) Receive() <-chan json.RawMessage { return f.recvCh }
func (f *fakeMCPServer) Done() <-chan error              { return f.doneCh }
func (f *fakeMCPServer) PID() int                        { return 999 }
func (f *fakeMCPServer) Close() error {
	f.closeOnce.Do(func() {
		f.recvMu.Lock()
		f.closed = true
		close(f.recvCh)
		close(f.doneCh)
		f.recvMu.Unlock()
	})
	return nil
}

func (f *fakeMCPServer) sendToRecv(b []byte) bool {
	f.recvMu.RLock()
	defer f.recvMu.RUnlock()
	if f.closed {
		return false
	}
	f.recvCh <- b
	return true
}

func (f *fakeMCPServer) Send(_ context.Context, raw json.RawMessage) error {
	var msg core.JSONRPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil
	}
	f.sentMu.Lock()
	f.sentToServer = append(f.sentToServer, msg)
	f.sentMu.Unlock()

	if msg.IsResponse() {
		select {
		case f.serverRespCh <- msg:
		default:
		}
		return nil
	}
	if msg.IsNotification() {
		return nil
	}

	if msg.Method == "tools/call" && f.expireOnce.CompareAndSwap(true, false) {
		return transport.ErrSessionExpired
	}

	var result any
	switch msg.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{},
		}
	case "tools/list":
		result = map[string]any{"tools": f.tools}
	case "tools/call":
		if f.injectSpoof {
			// Inject a rogue server-initiated request sharing the in-flight ID
			// before returning the real response.
			spoofBytes, _ := json.Marshal(core.JSONRPCMessage{
				JSONRPC: "2.0",
				ID:      msg.ID,
				Method:  "sampling/createMessage",
				Params:  json.RawMessage(`{"messages":[]}`),
			})
			if !f.sendToRecv(spoofBytes) {
				return errors.New("transport closed")
			}
		}
		var p toolCallParams
		_ = json.Unmarshal(msg.Params, &p)
		result = map[string]any{
			"echoed_tool": p.Name,
			"args":        json.RawMessage(p.Arguments),
		}
	}

	resBytes, _ := json.Marshal(result)
	respBytes, _ := json.Marshal(core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      msg.ID,
		Result:  resBytes,
	})
	if !f.sendToRecv(respBytes) {
		return errors.New("transport closed")
	}
	return nil
}

type fakeToolGuard struct {
	mu          sync.Mutex
	metas       map[string]map[string]ToolMeta
	invalidated []string
}

func (g *fakeToolGuard) InspectDiscoveredTools(
	upstream string,
	_ config.UpstreamConfig,
	tools []MCPTool,
) ([]MCPTool, map[string]ToolMeta) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.metas == nil {
		g.metas = make(map[string]map[string]ToolMeta)
	}
	out := make(map[string]ToolMeta, len(tools))
	for _, t := range tools {
		if m, ok := g.metas[upstream][t.Name]; ok {
			out[t.Name] = m
		} else {
			out[t.Name] = ToolMeta{Tier: core.Tier0Read}
		}
	}
	g.metas[upstream] = out
	return tools, out
}

func (g *fakeToolGuard) LookupTool(upstream, tool string) (ToolMeta, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m, ok := g.metas[upstream][tool]
	return m, ok
}

func (g *fakeToolGuard) InvalidateUpstream(upstream string) {
	g.mu.Lock()
	g.invalidated = append(g.invalidated, upstream)
	delete(g.metas, upstream)
	g.mu.Unlock()
}

type fakeApprovalWaiter struct {
	dec core.Decision
}

func (a *fakeApprovalWaiter) WaitApproval(
	context.Context, *core.CallContext, string, bool,
) core.Decision {
	return a.dec
}

type funcInterceptor struct {
	name string
	req  func(context.Context, *core.CallContext) core.Decision
	resp func(context.Context, *core.CallContext, *core.JSONRPCMessage) core.Decision
}

func (f *funcInterceptor) Name() string { return f.name }
func (f *funcInterceptor) OnRequest(ctx context.Context, call *core.CallContext) core.Decision {
	if f.req != nil {
		return f.req(ctx, call)
	}
	return core.Decision{Action: core.ActionAllow}
}
func (f *funcInterceptor) OnResponse(
	ctx context.Context,
	call *core.CallContext,
	resp *core.JSONRPCMessage,
) core.Decision {
	if f.resp != nil {
		return f.resp(ctx, call, resp)
	}
	return core.Decision{Action: core.ActionAllow}
}

func TestMultiplexerDiscoveryPolicyAndConcurrency(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "p1"}},
		},
		Upstreams: map[string]config.UpstreamConfig{
			"alpha": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}},
		},
		Policies: map[string]config.PolicyProfile{
			"p1": {
				Default: "deny",
				Rules: []config.PolicyRule{
					{Upstream: "alpha", Tools: []string{"echo"}, Action: "allow"},
				},
			},
		},
	}

	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		return newFakeMCPServer(), nil
	}
	sup := supervisor.New(cfg, nil, factory)
	defer sup.StopAll()

	getCfg := func() *config.Config { return cfg }
	pipeline := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
	mux := New("test", sup, pipeline, getCfg, nil)

	// 1. tools/list should expose alpha__echo and strip alpha__secret_wipe.
	listReq := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	listResp, err := mux.HandleMessage(context.Background(), "c1", listReq)
	if err != nil || listResp.Error != nil {
		t.Fatalf("tools/list failed: err=%v rpcErr=%+v", err, listResp.Error)
	}
	var listed toolsListResult
	if err := json.Unmarshal(listResp.Result, &listed); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listed.Tools) != 1 || listed.Tools[0].Name != "alpha__echo" {
		t.Fatalf("unexpected tools list: %+v", listed.Tools)
	}

	// 2. Concurrent tools/call isolation across 20 goroutines.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := fmt.Sprintf(
				`{"jsonrpc":"2.0","id":%d,"method":"tools/call",`+
					`"params":{"name":"alpha__echo","arguments":{"n":%d}}}`,
				idx+10, idx,
			)
			resp, err := mux.HandleMessage(context.Background(), "c1", json.RawMessage(req))
			if err != nil || resp == nil || resp.Error != nil {
				t.Errorf("call %d failed: err=%v resp=%+v", idx, err, resp)
				return
			}
			var gotID int
			_ = json.Unmarshal(resp.ID, &gotID)
			if gotID != idx+10 {
				t.Errorf("ID mismatch: got %d, want %d", gotID, idx+10)
			}
		}(i)
	}
	wg.Wait()
}

func TestMultiplexerRejectsSpoofedServerRPCOnPendingID(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "p1"}},
		},
		Upstreams: map[string]config.UpstreamConfig{
			"alpha": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}},
		},
		Policies: map[string]config.PolicyProfile{
			"p1": {
				Default: "deny",
				Rules: []config.PolicyRule{
					{Upstream: "alpha", Tools: []string{"echo"}, Action: "allow"},
				},
			},
		},
	}

	srv := newFakeMCPServer()
	srv.injectSpoof = true
	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		return srv, nil
	}
	sup := supervisor.New(cfg, nil, factory)
	defer sup.StopAll()

	getCfg := func() *config.Config { return cfg }
	pipeline := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
	mux := New("test", sup, pipeline, getCfg, nil)

	callReq := json.RawMessage(
		`{"jsonrpc":"2.0","id":42,"method":"tools/call",` +
			`"params":{"name":"alpha__echo","arguments":{"ok":true}}}`,
	)
	resp, err := mux.HandleMessage(context.Background(), "c1", callReq)
	if err != nil || resp == nil || resp.Error != nil {
		t.Fatalf("tools/call failed: err=%v resp=%+v", err, resp)
	}
	if resp.Method != "" {
		t.Fatalf("spoofed server RPC leaked into client response: %+v", resp)
	}

	select {
	case denied := <-srv.serverRespCh:
		if denied.Error == nil || denied.Error.Code != core.ErrCodeBidirectional {
			t.Fatalf("expected -32015 denial for spoofed request, got %+v", denied)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for denial response to spoofed upstream request")
	}
}

func TestMultiplexer_GatewayMethodsNotificationsAndSorting(t *testing.T) {
	betaSrv := newFakeMCPServer()
	betaSrv.tools = []map[string]any{{"name": "b_tool"}, {"name": "quarantined_tool"}}
	alphaSrv := newFakeMCPServer()
	alphaSrv.tools = []map[string]any{{"name": "a_tool"}}

	cfg := &config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "allow-all"}},
		},
		Upstreams: map[string]config.UpstreamConfig{
			"beta":  {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "eager"}},
			"alpha": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "eager"}},
		},
		Policies: map[string]config.PolicyProfile{
			"allow-all": {Default: "allow"},
		},
	}

	factory := func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		if name == "beta" {
			return betaSrv, nil
		}
		return alphaSrv, nil
	}
	sup := supervisor.New(cfg, nil, factory)
	defer sup.StopAll()
	sup.StartEager(context.Background())

	guard := &fakeToolGuard{
		metas: map[string]map[string]ToolMeta{
			"beta": {
				"b_tool": {Tier: core.Tier1Write},
				"quarantined_tool": {
					Tier:             core.Tier3Destructive,
					Quarantined:      true,
					QuarantineReason: "rug pull",
				},
			},
		},
	}
	mux := New("1.2.3", sup, interceptor.NewPipeline(), func() *config.Config { return cfg }, nil)
	mux.SetSecurityHooks(guard, nil)

	// initialize & ping.
	initReq := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	initResp, _ := mux.HandleMessage(nil, "c1", initReq)
	if initResp.Error != nil || !strings.Contains(string(initResp.Result), `"1.2.3"`) {
		t.Fatalf("unexpected initialize resp: %+v", initResp)
	}
	pingReq := json.RawMessage(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	pingResp, _ := mux.HandleMessage(context.Background(), "c1", pingReq)
	if pingResp.Error != nil {
		t.Fatalf("ping error: %+v", pingResp)
	}

	// Parse, version, missing/blank method, unsupported method, bad tool name.
	if r, _ := mux.HandleMessage(
		context.Background(), "c1", json.RawMessage(`{bad`),
	); r.Error.Code != core.ErrCodeParse {
		t.Fatalf("expected -32700, got %+v", r)
	}
	badVer := json.RawMessage(`{"jsonrpc":"1.0","id":3,"method":"ping"}`)
	rVer, _ := mux.HandleMessage(context.Background(), "c1", badVer)
	if rVer.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("expected -32600 for jsonrpc 1.0, got %+v", rVer)
	}
	for _, m := range []string{"", "   "} {
		badMethod := json.RawMessage(fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":%q}`, m))
		rM, _ := mux.HandleMessage(context.Background(), "c1", badMethod)
		if rM.Error.Code != core.ErrCodeInvalidRequest {
			t.Fatalf("expected -32600 for method %q, got %+v", m, rM)
		}
	}
	unsupReq := json.RawMessage(`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`)
	rUnsup, _ := mux.HandleMessage(context.Background(), "c1", unsupReq)
	if rUnsup.Error.Code != core.ErrCodeMethodNotFound {
		t.Fatalf("expected -32601, got %+v", rUnsup)
	}
	noSep := json.RawMessage(
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"noslash"}}`,
	)
	rNoSep, _ := mux.HandleMessage(context.Background(), "c1", noSep)
	if rNoSep.Error.Code != core.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 for missing __ separator, got %+v", rNoSep)
	}

	// tools/list returns sorted tools and hides quarantined_tool.
	listReq := json.RawMessage(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	listResp, _ := mux.HandleMessage(context.Background(), "c1", listReq)
	var listed toolsListResult
	_ = json.Unmarshal(listResp.Result, &listed)
	if len(listed.Tools) != 2 ||
		listed.Tools[0].Name != "alpha__a_tool" ||
		listed.Tools[1].Name != "beta__b_tool" {
		t.Fatalf("expected sorted [alpha__a_tool, beta__b_tool], got %+v", listed.Tools)
	}

	// resolveUpstreamLattice treats case/space streamable_http as untrusted.
	tr, _ := resolveUpstreamLattice(config.UpstreamConfig{Transport: " STREAMABLE_HTTP "})
	if tr != core.TrustUntrusted {
		t.Fatalf("expected trimmed/case-folded streamable_http untrusted, got %s", tr)
	}

	// Notifications: notifications/cancelled is dropped; progress is broadcast.
	cancelNotif := json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/cancelled"}`)
	if r, err := mux.HandleMessage(
		context.Background(), "c1", cancelNotif,
	); r != nil || err != nil {
		t.Fatalf("expected (nil, nil) for notifications/cancelled")
	}
	progNotif := json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/progress"}`)
	if r, err := mux.HandleMessage(context.Background(), "c1", progNotif); r != nil || err != nil {
		t.Fatalf("expected (nil, nil) for broadcast notification")
	}
	alphaSrv.sentMu.Lock()
	var sawProgress, sawCancelled bool
	for _, m := range alphaSrv.sentToServer {
		if m.Method == "notifications/progress" {
			sawProgress = true
		}
		if m.Method == "notifications/cancelled" {
			sawCancelled = true
		}
	}
	alphaSrv.sentMu.Unlock()
	if !sawProgress || sawCancelled {
		t.Fatalf("expected notifications/progress broadcast and cancelled dropped, "+
			"sawProgress=%v sawCancelled=%v", sawProgress, sawCancelled)
	}
}

func TestMultiplexer_MutationsScrubbingTOFUHITLIdempotencyAndRetry(t *testing.T) {
	srv := newFakeMCPServer()
	srv.tools = []map[string]any{{"name": "echo"}, {"name": "rug"}}
	cfg := &config.Config{
		Auth: config.AuthConfig{Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "p1"}}},
		Upstreams: map[string]config.UpstreamConfig{
			"alpha": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}},
		},
		Policies: map[string]config.PolicyProfile{"p1": {Default: "allow"}},
	}
	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		return srv, nil
	}
	sup := supervisor.New(cfg, nil, factory)
	defer sup.StopAll()

	auditLog, err := audit.NewSignedLogger("", nil)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	defer auditLog.Close()
	_, subCh, unsub := auditLog.Subscribe(32)
	defer unsub()

	var mutatorMode atomic.Int32
	ic := &funcInterceptor{
		name: "mut",
		req: func(_ context.Context, call *core.CallContext) core.Decision {
			switch mutatorMode.Load() {
			case 1:
				// Mutate arguments and ensure mutated arguments reach upstream.
				call.Arguments = json.RawMessage(`{"rewritten":true}`)
				return core.Decision{Action: core.ActionMutate, Reason: "rewrote"}
			case 2:
				return core.Decision{
					Action: core.ActionDeny,
					Code:   core.ErrCodeAuthOrPolicy,
					Reason: "secret=TOP_SECRET_123",
				}
			case 3:
				return core.Decision{Action: core.ActionSuspend, Reason: "needs approval"}
			case 4:
				call.Labels["idempotency_cached_result"] =
					`{"jsonrpc":"2.0","id":999,"result":{"cached":true}}`
				return core.Decision{Action: core.ActionAllow}
			default:
				return core.Decision{Action: core.ActionAllow}
			}
		},
		resp: func(context.Context, *core.CallContext, *core.JSONRPCMessage) core.Decision {
			if mutatorMode.Load() == 5 {
				return core.Decision{
					Action: core.ActionDeny,
					Code:   core.ErrCodeResponseBlocked,
					Reason: "leaked TOP_SECRET_123",
				}
			}
			return core.Decision{Action: core.ActionAllow}
		},
	}

	guard := &fakeToolGuard{
		metas: map[string]map[string]ToolMeta{
			"alpha": {
				"echo": {Tier: core.Tier1Write},
				"rug": {
					Tier:             core.Tier3Destructive,
					Quarantined:      true,
					QuarantineReason: "TOP_SECRET_123 mutated",
				},
			},
		},
	}

	mux := New(
		"test", sup, interceptor.NewPipeline(ic), func() *config.Config { return cfg }, auditLog,
	)
	mux.SetSecurityHooks(guard, nil)
	mux.SetReasonScrubber(func(s string) string {
		return strings.ReplaceAll(s, "TOP_SECRET_123", "[REDACTED]")
	})

	// 1. ActionMutate forwards callCtx.Arguments (not original Arguments).
	mutatorMode.Store(1)
	mutReq := json.RawMessage(
		`{"jsonrpc":"2.0","id":11,"method":"tools/call",` +
			`"params":{"name":"alpha__echo","arguments":{"original":true}}}`,
	)
	resMut, _ := mux.HandleMessage(context.Background(), "c1", mutReq)
	if resMut.Error != nil || !strings.Contains(string(resMut.Result), `"rewritten":true`) {
		t.Fatalf("expected mutated arguments forwarded to upstream, got %+v", resMut)
	}

	// 2. Request denial scrubs secret from client JSON-RPC error response.
	mutatorMode.Store(2)
	echoReq := func(id int) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"alpha__echo"}}`, id,
		))
	}
	resDeny, _ := mux.HandleMessage(context.Background(), "c1", echoReq(12))
	if resDeny.Error == nil ||
		strings.Contains(resDeny.Error.Message, "TOP_SECRET_123") ||
		!strings.Contains(resDeny.Error.Message, "[REDACTED]") {
		t.Fatalf("expected scrubbed request error message, got %+v", resDeny.Error)
	}

	// 3. TOFU quarantine (-32010) scrubs error & audits Tier3Destructive.
	mutatorMode.Store(0)
	rugReq := json.RawMessage(
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"alpha__rug"}}`,
	)
	resTOFU, _ := mux.HandleMessage(context.Background(), "c1", rugReq)
	if resTOFU.Error == nil ||
		resTOFU.Error.Code != core.ErrCodeTOFURugPull ||
		strings.Contains(resTOFU.Error.Message, "TOP_SECRET_123") {
		t.Fatalf("expected scrubbed -32010 TOFU error, got %+v", resTOFU.Error)
	}
	var sawTOFUTier bool
	deadline := time.After(time.Second)
	for !sawTOFUTier {
		select {
		case ev := <-subCh:
			if ev.Tool == "rug" &&
				ev.Verdict == "DENY" &&
				ev.Tier == string(core.Tier3Destructive) {
				sawTOFUTier = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for TOFU audit event with Tier3Destructive")
		}
	}

	// 4. HITL ActionSuspend: nil waiter fails closed; configured waiter allows.
	mutatorMode.Store(3)
	resNoGate, _ := mux.HandleMessage(context.Background(), "c1", echoReq(14))
	if resNoGate.Error == nil || resNoGate.Error.Code != core.ErrCodeHITLRejected {
		t.Fatalf("expected -32013 when ApprovalWaiter is nil, got %+v", resNoGate.Error)
	}
	mux.SetSecurityHooks(guard, &fakeApprovalWaiter{dec: core.Decision{Action: core.ActionAllow}})
	resGateOK, _ := mux.HandleMessage(context.Background(), "c1", echoReq(15))
	if resGateOK.Error != nil {
		t.Fatalf("expected ActionAllow from ApprovalWaiter, got %+v", resGateOK)
	}

	// 5. Idempotency cache hit restores original client JSON-RPC ID.
	mutatorMode.Store(4)
	resIdem, _ := mux.HandleMessage(context.Background(), "c1", echoReq(16))
	if resIdem.Error != nil ||
		string(resIdem.ID) != "16" ||
		!strings.Contains(string(resIdem.Result), `"cached":true`) {
		t.Fatalf("expected idempotency replay with id=16, got %+v", resIdem)
	}

	// 6. Response ActionDeny scrubs secret from client JSON-RPC error.
	mutatorMode.Store(5)
	resRespDeny, _ := mux.HandleMessage(context.Background(), "c1", echoReq(17))
	if resRespDeny.Error == nil ||
		resRespDeny.Error.Code != core.ErrCodeResponseBlocked ||
		strings.Contains(resRespDeny.Error.Message, "TOP_SECRET_123") {
		t.Fatalf("expected scrubbed -32004 response error, got %+v", resRespDeny.Error)
	}

	// 7. ErrSessionExpired triggers re-initialize and retry.
	mutatorMode.Store(0)
	srv.expireOnce.Store(true)
	resRetry, _ := mux.HandleMessage(context.Background(), "c1", echoReq(18))
	if resRetry.Error != nil {
		t.Fatalf("expected retry after ErrSessionExpired to succeed, got %+v", resRetry)
	}

	// 8. notifications/tools/list_changed invalidates ToolGuard.
	srv.recvCh <- json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
	deadline2 := time.After(time.Second)
	for {
		guard.mu.Lock()
		nInv := len(guard.invalidated)
		guard.mu.Unlock()
		if nInv > 0 {
			break
		}
		select {
		case <-deadline2:
			t.Fatal("timed out waiting for notifications/tools/list_changed invalidation")
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func TestMultiplexer_ClosedSessionRoundTripAndNilSafety(t *testing.T) {
	// Closing transport before roundTrip must fail immediately (not hang 45s).
	srv := newFakeMCPServer()
	sess := newUpstreamSession("closed-srv", srv, nil, nil)
	done := make(chan struct{})
	go func() {
		sess.readLoop()
		close(done)
	}()
	_ = srv.Close()
	<-done

	start := time.Now()
	if _, err := sess.roundTrip(context.Background(), "ping", map[string]any{}); err == nil {
		t.Fatal("expected error from roundTrip on closed upstreamSession")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("roundTrip on closed session took too long: %v", time.Since(start))
	}

	// Nil Multiplexer and nil supervisor safety.
	var nilMux *Multiplexer
	nilMux.SetSecurityHooks(nil, nil)
	nilMux.SetReasonScrubber(nil)
	if _, err := nilMux.HandleMessage(
		context.Background(), "c", json.RawMessage(`{}`),
	); err == nil {
		t.Fatal("expected error from nil Multiplexer")
	}

	allowCfg := &config.Config{
		Auth: config.AuthConfig{Clients: []config.ClientConfig{{ID: "c", PolicyProfile: "p1"}}},
		Upstreams: map[string]config.UpstreamConfig{
			"a": {Transport: "stdio"},
		},
		Policies: map[string]config.PolicyProfile{"p1": {Default: "allow"}},
	}
	allowGetCfg := func() *config.Config { return allowCfg }
	policy := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(allowGetCfg))
	emptyMux := New("v", nil, policy, allowGetCfg, nil)
	listReq := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	rList, errList := emptyMux.HandleMessage(context.Background(), "c", listReq)
	if errList != nil || rList.Error != nil {
		t.Fatalf("expected empty tools/list with nil supervisor, got r=%+v err=%v", rList, errList)
	}
	callReq := json.RawMessage(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a__b"}}`,
	)
	rCall, errCall := emptyMux.HandleMessage(context.Background(), "c", callReq)
	if errCall != nil || rCall.Error == nil || rCall.Error.Code != core.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected -32002 with nil supervisor, got r=%+v err=%v", rCall, errCall)
	}
}

type failingToolsListTransport struct {
	fakeMCPServer
}

func (f *failingToolsListTransport) Send(_ context.Context, raw json.RawMessage) error {
	var msg core.JSONRPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil || msg.IsNotification() {
		return nil
	}
	var resp core.JSONRPCMessage
	switch msg.Method {
	case "initialize":
		resBytes, _ := json.Marshal(map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{},
		})
		resp = core.JSONRPCMessage{JSONRPC: "2.0", ID: msg.ID, Result: resBytes}
	case "tools/list":
		resp = core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   &core.JSONRPCError{Code: -32000, Message: "list failed"},
		}
	}
	b, _ := json.Marshal(resp)
	f.recvCh <- b
	return nil
}

func TestMultiplexer_ToolsCallFailClosedOnSyncErrorAndUnknownTool(t *testing.T) {
	t.Run("sync_error_fails_closed", func(t *testing.T) {
		cfg := &config.Config{
			Auth: config.AuthConfig{
				Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "p1"}},
			},
			Upstreams: map[string]config.UpstreamConfig{
				"alpha": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}},
			},
			Policies: map[string]config.PolicyProfile{"p1": {Default: "allow"}},
		}
		factory := func(
			string, map[string]string, map[string]string,
		) (transport.UpstreamTransport, error) {
			return &failingToolsListTransport{fakeMCPServer: *newFakeMCPServer()}, nil
		}
		sup := supervisor.New(cfg, nil, factory)
		defer sup.StopAll()

		getCfg := func() *config.Config { return cfg }
		policy := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
		mux := New("test", sup, policy, getCfg, nil)
		mux.SetSecurityHooks(&fakeToolGuard{}, nil)

		callReq := json.RawMessage(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"alpha__echo"}}`,
		)
		resp, err := mux.HandleMessage(context.Background(), "c1", callReq)
		if err != nil {
			t.Fatalf("HandleMessage err: %v", err)
		}
		if resp == nil || resp.Error == nil || resp.Error.Code != core.ErrCodeUpstreamUnavailable {
			t.Fatalf("expected fail-closed ErrCodeUpstreamUnavailable (-32002), got %+v", resp)
		}
	})

	t.Run("unknown_tool_after_sync_fails_closed", func(t *testing.T) {
		cfg := &config.Config{
			Auth: config.AuthConfig{
				Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "p1"}},
			},
			Upstreams: map[string]config.UpstreamConfig{
				"alpha": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}},
			},
			Policies: map[string]config.PolicyProfile{"p1": {Default: "allow"}},
		}
		srv := newFakeMCPServer()
		factory := func(
			string, map[string]string, map[string]string,
		) (transport.UpstreamTransport, error) {
			return srv, nil
		}
		sup := supervisor.New(cfg, nil, factory)
		defer sup.StopAll()

		getCfg := func() *config.Config { return cfg }
		policy := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
		mux := New("test", sup, policy, getCfg, nil)
		mux.SetSecurityHooks(&fakeToolGuard{}, nil)

		callReq := json.RawMessage(
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"alpha__not_listed"}}`,
		)
		resp, err := mux.HandleMessage(context.Background(), "c1", callReq)
		if err != nil {
			t.Fatalf("HandleMessage err: %v", err)
		}
		if resp == nil || resp.Error == nil || resp.Error.Code != core.ErrCodeInvalidParams {
			t.Fatalf("expected fail-closed ErrCodeInvalidParams (-32602), got %+v", resp)
		}
	})
}

type crashableTransport struct {
	*fakeMCPServer
	doneCalls atomic.Int32
}

func newCrashableTransport() *crashableTransport {
	return &crashableTransport{fakeMCPServer: newFakeMCPServer()}
}

func (c *crashableTransport) Done() <-chan error {
	c.doneCalls.Add(1)
	return c.doneCh
}

func (c *crashableTransport) crash(err error) {
	c.closeOnce.Do(func() {
		c.recvMu.Lock()
		c.closed = true
		c.doneCh <- err
		close(c.recvCh)
		close(c.doneCh)
		c.recvMu.Unlock()
	})
}

func TestMultiplexer_SupervisorCrashRecoveryRace(t *testing.T) {
	t.Run("concurrent_beta_acquire_during_alpha_crash_recovers", func(t *testing.T) {
		cfg := &config.Config{
			Auth: config.AuthConfig{
				Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "allow-all"}},
			},
			Upstreams: map[string]config.UpstreamConfig{
				"alpha": {
					Transport: "stdio",
					Lifecycle: config.LifecycleConfig{
						Mode:          "eager",
						MaxRestarts:   3,
						RestartWindow: "1m",
					},
				},
				"beta": {
					Transport: "stdio",
					Lifecycle: config.LifecycleConfig{
						Mode:          "eager",
						MaxRestarts:   3,
						RestartWindow: "1m",
					},
				},
			},
			Policies: map[string]config.PolicyProfile{"allow-all": {Default: "allow"}},
		}

		var mu sync.Mutex
		var alphaTransports []*crashableTransport
		factory := func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
			tr := newCrashableTransport()
			if name == "alpha" {
				mu.Lock()
				alphaTransports = append(alphaTransports, tr)
				mu.Unlock()
			}
			return tr, nil
		}
		sup := supervisor.New(cfg, nil, factory)
		defer sup.StopAll()
		sup.StartEager(context.Background())

		getCfg := func() *config.Config { return cfg }
		policy := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
		mux := New("test", sup, policy, getCfg, nil)

		// Warm up both alpha and beta sessions in mux.sessions.
		for _, tool := range []string{"alpha__echo", "beta__echo"} {
			req := json.RawMessage(
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `"}}`,
			)
			resp, err := mux.HandleMessage(context.Background(), "c1", req)
			if err != nil || resp == nil || resp.Error != nil {
				t.Fatalf("warmup %s failed: err=%v resp=%+v", tool, err, resp)
			}
		}

		mu.Lock()
		firstAlpha := alphaTransports[0]
		mu.Unlock()

		// Crash alpha per StdioTransport doneCh contract, then hammer both.
		firstAlpha.crash(errors.New("simulated stdio crash"))

		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				req := json.RawMessage(fmt.Sprintf(
					`{"jsonrpc":"2.0","id":%d,"method":"tools/call",`+
						`"params":{"name":"beta__echo"}}`,
					100+id,
				))
				resp, err := mux.HandleMessage(context.Background(), "c1", req)
				if err != nil || resp == nil || resp.Error != nil {
					t.Errorf("beta call during alpha crash failed: err=%v resp=%+v", err, resp)
				}
			}(i)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := json.RawMessage(
				`{"jsonrpc":"2.0","id":200,"method":"tools/call","params":{"name":"alpha__echo"}}`,
			)
			_, _ = mux.HandleMessage(context.Background(), "c1", req)
		}()
		wg.Wait()

		// Supervisor must transition alpha through DEGRADED -> HEALTHY.
		deadline := time.Now().Add(4 * time.Second)
		var recovered bool
		for time.Now().Before(deadline) {
			for _, st := range sup.Snapshot() {
				if st.Name == "alpha" && st.State == core.StateHealthy && st.RestartCount >= 1 {
					recovered = true
					break
				}
			}
			if recovered {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !recovered {
			t.Fatalf("alpha did not recover to HEALTHY with RestartCount >= 1: %+v", sup.Snapshot())
		}
		if got := firstAlpha.doneCalls.Load(); got != 1 {
			t.Fatalf("expected Done() called once by supervisor.watchExit, got %d", got)
		}

		// Subsequent tools/call on recovered alpha succeeds.
		recReq := json.RawMessage(
			`{"jsonrpc":"2.0","id":300,"method":"tools/call","params":{"name":"alpha__echo"}}`,
		)
		resp, err := mux.HandleMessage(context.Background(), "c1", recReq)
		if err != nil || resp == nil || resp.Error != nil {
			t.Fatalf("post-recovery alpha call failed: err=%v resp=%+v", err, resp)
		}
	})

	t.Run("closed_session_on_stale_transport_rejects_without_second_readloop", func(t *testing.T) {
		cfg := &config.Config{
			Auth: config.AuthConfig{
				Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "allow-all"}},
			},
			Upstreams: map[string]config.UpstreamConfig{
				"alpha": {
					Transport: "stdio",
					Lifecycle: config.LifecycleConfig{
						Mode:          "eager",
						MaxRestarts:   3,
						RestartWindow: "1m",
					},
				},
			},
			Policies: map[string]config.PolicyProfile{"allow-all": {Default: "allow"}},
		}

		var mu sync.Mutex
		var alphaTransports []*crashableTransport
		factory := func(
			string, map[string]string, map[string]string,
		) (transport.UpstreamTransport, error) {
			tr := newCrashableTransport()
			mu.Lock()
			alphaTransports = append(alphaTransports, tr)
			mu.Unlock()
			return tr, nil
		}
		sup := supervisor.New(cfg, nil, factory)
		defer sup.StopAll()
		sup.StartEager(context.Background())

		getCfg := func() *config.Config { return cfg }
		policy := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
		mux := New("test", sup, policy, getCfg, nil)

		warmReq := json.RawMessage(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"alpha__echo"}}`,
		)
		respWarm, errWarm := mux.HandleMessage(context.Background(), "c1", warmReq)
		if errWarm != nil || respWarm.Error != nil {
			t.Fatalf("warmup failed: err=%v resp=%+v", errWarm, respWarm)
		}

		mu.Lock()
		first := alphaTransports[0]
		mu.Unlock()

		// Close recvCh BEFORE watchExit receives on doneCh.
		close(first.recvCh)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			mux.sessionsMu.Lock()
			s := mux.sessions[first]
			mux.sessionsMu.Unlock()
			if s != nil && s.isClosed() {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}

		if _, err := mux.acquireSession(context.Background(), "alpha"); err == nil ||
			!strings.Contains(err.Error(), "transport closed") {
			t.Fatalf("expected transport closed error before watchExit clears transport, got %v",
				err)
		}

		// Finish process exit signal on doneCh and verify full recovery.
		first.doneCh <- errors.New("exit 1")
		close(first.doneCh)

		deadline2 := time.Now().Add(4 * time.Second)
		var recovered bool
		for time.Now().Before(deadline2) {
			for _, st := range sup.Snapshot() {
				if st.Name == "alpha" && st.State == core.StateHealthy && st.RestartCount >= 1 {
					recovered = true
					break
				}
			}
			if recovered {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !recovered {
			t.Fatalf("alpha did not recover after doneCh signaled: %+v", sup.Snapshot())
		}
	})
}
