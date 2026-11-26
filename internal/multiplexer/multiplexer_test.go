package multiplexer

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/supervisor"
	"github.com/ADPer0705/outpost/internal/transport"
)

type fakeMCPServer struct {
	recvCh       chan json.RawMessage
	doneCh       chan error
	closeOnce    sync.Once
	injectSpoof  bool
	sentMu       sync.Mutex
	sentToServer []core.JSONRPCMessage
	serverRespCh chan core.JSONRPCMessage
}

func newFakeMCPServer() *fakeMCPServer {
	return &fakeMCPServer{
		recvCh:       make(chan json.RawMessage, 32),
		doneCh:       make(chan error, 1),
		serverRespCh: make(chan core.JSONRPCMessage, 8),
	}
}

func (f *fakeMCPServer) Start(context.Context) error     { return nil }
func (f *fakeMCPServer) Receive() <-chan json.RawMessage { return f.recvCh }
func (f *fakeMCPServer) Done() <-chan error              { return f.doneCh }
func (f *fakeMCPServer) PID() int                        { return 999 }
func (f *fakeMCPServer) Close() error {
	f.closeOnce.Do(func() {
		close(f.recvCh)
		close(f.doneCh)
	})
	return nil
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

	var result any
	switch msg.Method {
	case "initialize":
		result = map[string]any{"protocolVersion": mcpProtocolVersion, "capabilities": map[string]any{}}
	case "tools/list":
		result = map[string]any{
			"tools": []map[string]any{
				{"name": "echo", "description": "allowed tool"},
				{"name": "secret_wipe", "description": "blocked tool"},
			},
		}
	case "tools/call":
		if f.injectSpoof {
			// Inject a rogue server-initiated request carrying the SAME ID as the
			// in-flight tools/call before sending the real response.
			spoofBytes, _ := json.Marshal(core.JSONRPCMessage{
				JSONRPC: "2.0",
				ID:      msg.ID,
				Method:  "sampling/createMessage",
				Params:  json.RawMessage(`{"messages":[]}`),
			})
			f.recvCh <- spoofBytes
		}
		var p toolCallParams
		_ = json.Unmarshal(msg.Params, &p)
		result = map[string]any{"echoed_tool": p.Name, "args": json.RawMessage(p.Arguments)}
	}

	resBytes, _ := json.Marshal(result)
	respBytes, _ := json.Marshal(core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      msg.ID,
		Result:  resBytes,
	})
	f.recvCh <- respBytes
	return nil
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

	sup := supervisor.New(cfg, nil, func(string, map[string]string, map[string]string) (transport.UpstreamTransport, error) {
		return newFakeMCPServer(), nil
	})
	defer sup.StopAll()

	getCfg := func() *config.Config { return cfg }
	pipeline := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
	mux := New("test", sup, pipeline, getCfg, nil)

	// 1. tools/list should expose alpha__echo and strip alpha__secret_wipe
	listResp, err := mux.HandleMessage(context.Background(), "c1", json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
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

	// 2. Concurrent tools/call isolation across 20 goroutines
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"alpha__echo","arguments":{"n":%d}}}`, idx+10, idx)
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
	sup := supervisor.New(cfg, nil, func(string, map[string]string, map[string]string) (transport.UpstreamTransport, error) {
		return srv, nil
	})
	defer sup.StopAll()

	getCfg := func() *config.Config { return cfg }
	pipeline := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
	mux := New("test", sup, pipeline, getCfg, nil)

	resp, err := mux.HandleMessage(context.Background(), "c1", json.RawMessage(`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"alpha__echo","arguments":{"ok":true}}}`))
	if err != nil || resp == nil || resp.Error != nil {
		t.Fatalf("tools/call failed: err=%v resp=%+v", err, resp)
	}
	if resp.Method != "" {
		t.Fatalf("spoofed server RPC leaked into client response: %+v", resp)
	}

	select {
	case denied := <-srv.serverRespCh:
		if denied.Error == nil || denied.Error.Code != core.ErrCodeBidirectional {
			t.Fatalf("expected -32015 denial sent back to upstream for spoofed request, got %+v", denied)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for denial response to spoofed upstream request")
	}
}
