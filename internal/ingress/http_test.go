package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"github.com/ADPer0705/outpost/internal/supervisor"
	"github.com/ADPer0705/outpost/internal/transport"
)

type nopTransport struct {
	recv chan json.RawMessage
	done chan error
}

func newNopTransport() *nopTransport {
	return &nopTransport{recv: make(chan json.RawMessage), done: make(chan error)}
}
func (n *nopTransport) Start(context.Context) error                 { return nil }
func (n *nopTransport) Send(context.Context, json.RawMessage) error { return nil }
func (n *nopTransport) Receive() <-chan json.RawMessage             { return n.recv }
func (n *nopTransport) Done() <-chan error                          { return n.done }
func (n *nopTransport) PID() int                                    { return 1 }
func (n *nopTransport) Close() error                                { return nil }

func setupTestIngress(t *testing.T) (*HTTPHandler, string, string) {
	t.Helper()
	tok1 := "op_live_agent1"
	tok2 := "op_live_agent2"
	hash := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	cfg := &config.Config{
		Server: config.ServerConfig{
			Listen:       "127.0.0.1:8080",
			MaxBodyBytes: 1024,
		},
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{
				{ID: "c1", TokenHash: hash(tok1), PolicyProfile: "p1"},
				{ID: "c2", TokenHash: hash(tok2), PolicyProfile: "p1"},
			},
		},
	}
	getCfg := func() *config.Config { return cfg }
	sup := supervisor.New(cfg, nil, func(string, map[string]string, map[string]string) (transport.UpstreamTransport, error) {
		return newNopTransport(), nil
	})
	t.Cleanup(sup.StopAll)
	mux := multiplexer.New("test", sup, interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg)), getCfg, nil)
	return NewHTTPHandler(getCfg, mux), tok1, tok2
}

func TestIngressHardeningStrictRPCAndSessionBinding(t *testing.T) {
	h, tok1, tok2 := setupTestIngress(t)
	sm := http.NewServeMux()
	h.Register(sm)

	post := func(host, origin, tok, sid string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		rec := httptest.NewRecorder()
		sm.ServeHTTP(rec, req)
		return rec
	}

	// 1. DNS rebinding Host rejected with 403
	if rec := post("evil.com:8080", "", tok1, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host, got %d", rec.Code)
	}

	// 2. Untrusted Origin rejected with 403
	if rec := post("127.0.0.1:8080", "http://evil.com", tok1, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got %d", rec.Code)
	}

	// 3. Oversized body rejected with 413 instead of silently truncated
	big := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("a", 2048) + `"}}`)
	if rec := post("127.0.0.1:8080", "", tok1, "", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec.Code)
	}

	// 4. Batch array rejected with -32600
	rec := post("127.0.0.1:8080", "", tok1, "", []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for batch array, got %d", rec.Code)
	}
	var rpcErr core.JSONRPCMessage
	_ = json.Unmarshal(rec.Body.Bytes(), &rpcErr)
	if rpcErr.Error == nil || rpcErr.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("expected -32600 for batch array, got %+v", rpcErr)
	}

	// 5. Missing jsonrpc:"2.0" rejected
	if rec := post("127.0.0.1:8080", "", tok1, "", []byte(`{"id":1,"method":"ping"}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing jsonrpc version, got %d", rec.Code)
	}

	// 6. Initialize mints Mcp-Session-Id bound to c1, rejected when presented by c2
	initRec := post("127.0.0.1:8080", "", tok1, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d %s", initRec.Code, initRec.Body.String())
	}
	sid := initRec.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("expected Mcp-Session-Id header from initialize")
	}
	if initRec.Header().Get("Traceparent") == "" {
		t.Fatal("expected Traceparent header from initialize")
	}

	if rec := post("127.0.0.1:8080", "", tok1, sid, []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for c1 with own session, got %d", rec.Code)
	}
	if rec := post("127.0.0.1:8080", "", tok2, sid, []byte(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when c2 uses c1 session, got %d", rec.Code)
	}

	// 7. GET /mcp returns 405 Method Not Allowed with Allow: POST (and checks Host)
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.Host = "127.0.0.1:8080"
	getRec := httptest.NewRecorder()
	sm.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed || getRec.Header().Get("Allow") != "POST" {
		t.Fatalf("expected 405 Allow: POST on GET /mcp, got %d Allow=%q", getRec.Code, getRec.Header().Get("Allow"))
	}
}
