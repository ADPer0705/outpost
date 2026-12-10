package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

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
			Listen:       "127.0.0.1:30000",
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
	if rec := post("evil.com:30000", "", tok1, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host, got %d", rec.Code)
	}

	// 2. Untrusted Origin rejected with 403
	if rec := post("127.0.0.1:30000", "http://evil.com", tok1, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got %d", rec.Code)
	}

	// 3. Oversized body rejected with 413 instead of silently truncated
	big := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("a", 2048) + `"}}`)
	if rec := post("127.0.0.1:30000", "", tok1, "", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec.Code)
	}

	// 4. Batch array rejected with -32600
	rec := post("127.0.0.1:30000", "", tok1, "", []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for batch array, got %d", rec.Code)
	}
	var rpcErr core.JSONRPCMessage
	_ = json.Unmarshal(rec.Body.Bytes(), &rpcErr)
	if rpcErr.Error == nil || rpcErr.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("expected -32600 for batch array, got %+v", rpcErr)
	}

	// 5. Missing jsonrpc:"2.0" rejected
	if rec := post("127.0.0.1:30000", "", tok1, "", []byte(`{"id":1,"method":"ping"}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing jsonrpc version, got %d", rec.Code)
	}

	// 6. Initialize mints Mcp-Session-Id bound to c1, rejected when presented by c2
	initRec := post("127.0.0.1:30000", "", tok1, "", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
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

	if rec := post("127.0.0.1:30000", "", tok1, sid, []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for c1 with own session, got %d", rec.Code)
	}
	if rec := post("127.0.0.1:30000", "", tok2, sid, []byte(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when c2 uses c1 session, got %d", rec.Code)
	}

	// 7. GET /mcp returns 405 Method Not Allowed with Allow: POST (and checks Host)
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.Host = "127.0.0.1:30000"
	getRec := httptest.NewRecorder()
	sm.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed || getRec.Header().Get("Allow") != "POST" {
		t.Fatalf("expected 405 Allow: POST on GET /mcp, got %d Allow=%q", getRec.Code, getRec.Header().Get("Allow"))
	}
}

func TestValidateHostAndOrigin(t *testing.T) {
	if err := ValidateHostAndOrigin(nil, "127.0.0.1:30000", nil, nil); err == nil {
		t.Fatal("expected error for nil request")
	}

	makeReq := func(host string, origins ...string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Host = host
		for _, o := range origins {
			req.Header.Add("Origin", o)
		}
		return req
	}

	tests := []struct {
		name           string
		host           string
		origins        []string
		listenAddr     string
		allowedHosts   []string
		allowedOrigins []string
		wantOK         bool
	}{
		{name: "empty host", host: "", listenAddr: "127.0.0.1:30000", wantOK: false},
		{name: "ipv4 loopback matching port", host: "127.0.0.1:30000", listenAddr: "127.0.0.1:30000", wantOK: true},
		{name: "localhost no port on explicit port rejected", host: "LOCALHOST", listenAddr: "127.0.0.1:30000", wantOK: false},
		{name: "localhost no port on port 80 allowed", host: "LOCALHOST", listenAddr: "127.0.0.1:80", wantOK: true},
		{name: "ipv6 loopback matching port", host: "[::1]:30000", listenAddr: ":30000", wantOK: true},
		{name: "ipv6 bare host on explicit port rejected", host: "[::1]", listenAddr: ":30000", wantOK: false},
		{name: "wrong port", host: "127.0.0.1:30001", listenAddr: "127.0.0.1:30000", wantOK: false},
		{name: "allowed host override", host: "mcp.internal:443", listenAddr: "127.0.0.1:30000", allowedHosts: []string{"MCP.INTERNAL:443"}, wantOK: true},
		{name: "trusted origin", host: "127.0.0.1:30000", origins: []string{"https://app.local"}, listenAddr: "127.0.0.1:30000", allowedOrigins: []string{"https://APP.local"}, wantOK: true},
		{name: "wildcard origin", host: "127.0.0.1:30000", origins: []string{"https://any.example"}, listenAddr: "127.0.0.1:30000", allowedOrigins: []string{"*"}, wantOK: true},
		{name: "smuggled second origin rejected", host: "127.0.0.1:30000", origins: []string{"https://app.local", "https://evil.example"}, listenAddr: "127.0.0.1:30000", allowedOrigins: []string{"https://app.local"}, wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateHostAndOrigin(makeReq(tc.host, tc.origins...), tc.listenAddr, tc.allowedHosts, tc.allowedOrigins)
			if (err == nil) != tc.wantOK {
				t.Fatalf("ValidateHostAndOrigin error = %v, wantOK=%v", err, tc.wantOK)
			}
		})
	}
}

func TestParseStrictJSONRPC(t *testing.T) {
	validCases := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"req-1","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}
	for _, raw := range validCases {
		if _, errResp := ParseStrictJSONRPC([]byte(raw)); errResp != nil {
			t.Fatalf("expected valid frame %s, got err=%+v", raw, errResp)
		}
	}

	invalidCases := []struct {
		name     string
		raw      string
		wantCode int
		wantID   string
	}{
		{name: "empty", raw: "   ", wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "scalar string body", raw: `"hello"`, wantCode: core.ErrCodeParse, wantID: "null"},
		{name: "bad json", raw: `{"jsonrpc":`, wantCode: core.ErrCodeParse, wantID: "null"},
		{name: "batch", raw: `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "wrong version preserves scalar id", raw: `{"jsonrpc":"1.0","id":42,"method":"ping"}`, wantCode: core.ErrCodeInvalidRequest, wantID: "42"},
		{name: "float id", raw: `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "exponent id", raw: `{"jsonrpc":"2.0","id":1e2,"method":"ping"}`, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "bool id", raw: `{"jsonrpc":"2.0","id":true,"method":"ping"}`, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "object id", raw: `{"jsonrpc":"2.0","id":{},"method":"ping"}`, wantCode: core.ErrCodeInvalidRequest, wantID: "null"},
		{name: "missing method", raw: `{"jsonrpc":"2.0","id":"abc"}`, wantCode: core.ErrCodeInvalidRequest, wantID: `"abc"`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, errResp := ParseStrictJSONRPC([]byte(tc.raw))
			if errResp == nil || errResp.Error == nil {
				t.Fatalf("expected JSON-RPC error for %s", tc.raw)
			}
			if errResp.Error.Code != tc.wantCode || string(errResp.ID) != tc.wantID {
				t.Fatalf("got code=%d id=%s, want code=%d id=%s", errResp.Error.Code, errResp.ID, tc.wantCode, tc.wantID)
			}
		})
	}
}

func TestIngressAuthSessionTTLHeadersTraceAndFailClosed(t *testing.T) {
	h, tok1, _ := setupTestIngress(t)
	now := time.Unix(1_700_000_000, 0)
	h.now = func() time.Time { return now }

	sm := http.NewServeMux()
	h.Register(sm)

	// GET /healthz returns 200 JSON.
	hzReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hzRec := httptest.NewRecorder()
	sm.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK || !strings.Contains(hzRec.Body.String(), `"ok":true`) {
		t.Fatalf("unexpected /healthz response: %d %s", hzRec.Code, hzRec.Body.String())
	}

	// GET /mcp checks Host against DNS rebinding.
	badGet := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	badGet.Host = "evil.example:30000"
	badGetRec := httptest.NewRecorder()
	sm.ServeHTTP(badGetRec, badGet)
	if badGetRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /mcp evil host, got %d", badGetRec.Code)
	}

	// Missing/malformed/wrong bearer token yields 401 + WWW-Authenticate.
	for _, authHdr := range []string{"", "Basic abc", "Bearer ", "Bearer wrong_tok"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "127.0.0.1:30000"
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		sm.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("authHdr=%q got status=%d www-auth=%q", authHdr, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}

	// Mcp-Method mismatch or smuggled extra Mcp-Method rejected with 400.
	mReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	mReq.Host = "127.0.0.1:30000"
	mReq.Header.Set("Authorization", "Bearer "+tok1)
	mReq.Header.Add("Mcp-Method", "ping")
	mReq.Header.Add("Mcp-Method", "tools/call")
	mRec := httptest.NewRecorder()
	sm.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on smuggled Mcp-Method, got %d", mRec.Code)
	}

	// Valid request strips Authorization header and propagates valid Traceparent.
	validTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	nReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	nReq.Host = "127.0.0.1:30000"
	nReq.Header.Set("Authorization", "Bearer "+tok1)
	nReq.Header.Set("Traceparent", "00-"+validTraceID+"-00f067aa0ba902b7-01")
	nRec := httptest.NewRecorder()
	sm.ServeHTTP(nRec, nReq)
	if nRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for notification, got %d %s", nRec.Code, nRec.Body.String())
	}
	if nReq.Header.Get("Authorization") != "" {
		t.Fatal("expected inbound Authorization header stripped from request")
	}
	if tp := nRec.Header().Get("Traceparent"); !strings.HasPrefix(tp, "00-"+validTraceID+"-") {
		t.Fatalf("expected preserved traceID in Traceparent, got %q", tp)
	}

	// Invalid W3C Traceparent values (ff version, zero traceID, zero parentID) mint a fresh valid trace.
	for _, badTP := range []string{
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
	} {
		tid, sid, tp := parseOrMintTrace(badTP)
		if tid == strings.Repeat("0", 32) || sid == strings.Repeat("0", 16) || strings.HasPrefix(tp, "ff-") {
			t.Fatalf("parseOrMintTrace(%q) returned invalid trace (%s, %s, %s)", badTP, tid, sid, tp)
		}
	}

	// Mint session, enforce RequireSessionID, and verify 30m idle TTL eviction.
	initReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	initReq.Host = "127.0.0.1:30000"
	initReq.Header.Set("Authorization", "Bearer "+tok1)
	initRec := httptest.NewRecorder()
	sm.ServeHTTP(initRec, initReq)
	sid := initRec.Header().Get("Mcp-Session-Id")

	cfg := h.getConfig()
	cfg.Server.RequireSessionID = true
	noSidReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	noSidReq.Host = "127.0.0.1:30000"
	noSidReq.Header.Set("Authorization", "Bearer "+tok1)
	noSidRec := httptest.NewRecorder()
	sm.ServeHTTP(noSidRec, noSidReq)
	if noSidRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when RequireSessionID=true and header missing, got %d", noSidRec.Code)
	}

	now = now.Add(31 * time.Minute)
	expReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":3,"method":"ping"}`))
	expReq.Host = "127.0.0.1:30000"
	expReq.Header.Set("Authorization", "Bearer "+tok1)
	expReq.Header.Set("Mcp-Session-Id", sid)
	expRec := httptest.NewRecorder()
	sm.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after session idle expiry, got %d", expRec.Code)
	}

	// Nil config/mux fails closed with 500.
	broken := NewHTTPHandler(nil, nil)
	brokenMux := http.NewServeMux()
	broken.Register(brokenMux)
	bReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{}`))
	bRec := httptest.NewRecorder()
	brokenMux.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 fail-closed when config/mux missing, got %d", bRec.Code)
	}
}

func TestIngressConcurrentRequests(t *testing.T) {
	h, tok1, tok2 := setupTestIngress(t)
	sm := http.NewServeMux()
	h.Register(sm)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tok := tok1
			if id%2 == 1 {
				tok = tok2
			}
			initReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
			initReq.Host = "127.0.0.1:30000"
			initReq.Header.Set("Authorization", "Bearer "+tok)
			initRec := httptest.NewRecorder()
			sm.ServeHTTP(initRec, initReq)
			sid := initRec.Header().Get("Mcp-Session-Id")

			for i := 0; i < 10; i++ {
				req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
				req.Host = "127.0.0.1:30000"
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Mcp-Session-Id", sid)
				rec := httptest.NewRecorder()
				sm.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent ping failed: status=%d", rec.Code)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestIngressMaxSessionsEviction(t *testing.T) {
	h, tok1, _ := setupTestIngress(t)
	now := time.Unix(1_700_000_000, 0)
	h.now = func() time.Time { return now }

	sm := http.NewServeMux()
	h.Register(sm)

	post := func(sid, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:30000"
		req.Header.Set("Authorization", "Bearer "+tok1)
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		rec := httptest.NewRecorder()
		sm.ServeHTTP(rec, req)
		return rec
	}

	sids := make([]string, 0, maxSessionsPerClient+1)
	for i := 0; i < maxSessionsPerClient+1; i++ {
		now = now.Add(time.Second)
		rec := post("", fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"initialize","params":{}}`, i+1))
		if rec.Code != http.StatusOK {
			t.Fatalf("initialize %d failed: %d (%s)", i, rec.Code, rec.Body.String())
		}
		sids = append(sids, rec.Header().Get("Mcp-Session-Id"))
	}

	h.sessMu.Lock()
	nSessions := len(h.sessions)
	h.sessMu.Unlock()
	if nSessions != maxSessionsPerClient {
		t.Fatalf("expected per-client ingress sessions capped at %d, got %d", maxSessionsPerClient, nSessions)
	}

	// Earliest session (sids[0]) was evicted -> 404; newest session remains valid -> 200.
	if rec := post(sids[0], `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("expected earliest evicted session to return 404, got %d", rec.Code)
	}
	if rec := post(sids[len(sids)-1], `{"jsonrpc":"2.0","id":2,"method":"ping"}`); rec.Code != http.StatusOK {
		t.Fatalf("expected newest session to return 200, got %d", rec.Code)
	}
}
