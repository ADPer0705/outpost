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
	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		return newNopTransport(), nil
	}
	sup := supervisor.New(cfg, nil, factory)
	t.Cleanup(sup.StopAll)
	pipeline := interceptor.NewPipeline(interceptor.NewPolicyInterceptor(getCfg))
	mux := multiplexer.New("test", sup, pipeline, getCfg, nil)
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

	// 1. DNS rebinding Host rejected with 403.
	pingBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec := post("evil.com:30000", "", tok1, "", pingBody); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host, got %d", rec.Code)
	}

	// 2. Untrusted Origin rejected with 403.
	recOrigin := post("127.0.0.1:30000", "http://evil.com", tok1, "", pingBody)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got %d", recOrigin.Code)
	}

	// 3. Oversized body rejected with 413 instead of silently truncated.
	big := []byte(
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` +
			strings.Repeat("a", 2048) + `"}}`,
	)
	recBig := post("127.0.0.1:30000", "", tok1, "", big)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", recBig.Code)
	}

	// 4. Batch array rejected with -32600.
	batchBody := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	rec := post("127.0.0.1:30000", "", tok1, "", batchBody)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for batch array, got %d", rec.Code)
	}
	var rpcErr core.JSONRPCMessage
	_ = json.Unmarshal(rec.Body.Bytes(), &rpcErr)
	if rpcErr.Error == nil || rpcErr.Error.Code != core.ErrCodeInvalidRequest {
		t.Fatalf("expected -32600 for batch array, got %+v", rpcErr)
	}

	// 5. Missing jsonrpc:"2.0" rejected.
	noVerBody := []byte(`{"id":1,"method":"ping"}`)
	if rec := post("127.0.0.1:30000", "", tok1, "", noVerBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing jsonrpc version, got %d", rec.Code)
	}

	// 6. Initialize mints Mcp-Session-Id bound to c1, rejected for c2.
	initBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	initRec := post("127.0.0.1:30000", "", tok1, "", initBody)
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

	ping2 := []byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if rec := post("127.0.0.1:30000", "", tok1, sid, ping2); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for c1 with own session, got %d", rec.Code)
	}
	ping3 := []byte(`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	if rec := post("127.0.0.1:30000", "", tok2, sid, ping3); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when c2 uses c1 session, got %d", rec.Code)
	}

	// 7. GET /mcp returns 405 Method Not Allowed with Allow: POST.
	getReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getReq.Host = "127.0.0.1:30000"
	getRec := httptest.NewRecorder()
	sm.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed || getRec.Header().Get("Allow") != "POST" {
		t.Fatalf("expected 405 Allow: POST on GET /mcp, got %d Allow=%q",
			getRec.Code, getRec.Header().Get("Allow"))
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
	pingBody := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, authHdr := range []string{"", "Basic abc", "Bearer ", "Bearer wrong_tok"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(pingBody))
		req.Host = "127.0.0.1:30000"
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		sm.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("authHdr=%q got status=%d www-auth=%q",
				authHdr, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}

	// Duplicate Authorization headers must be rejected with 401.
	dupAuthReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(pingBody))
	dupAuthReq.Host = "127.0.0.1:30000"
	dupAuthReq.Header.Add("Authorization", "Bearer "+tok1)
	dupAuthReq.Header.Add("Authorization", "Bearer wrong_tok")
	dupAuthRec := httptest.NewRecorder()
	sm.ServeHTTP(dupAuthRec, dupAuthReq)
	if dupAuthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on duplicate Authorization header, got %d", dupAuthRec.Code)
	}

	// Mcp-Method mismatch or smuggled extra Mcp-Method rejected with 400.
	mReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(pingBody))
	mReq.Host = "127.0.0.1:30000"
	mReq.Header.Set("Authorization", "Bearer "+tok1)
	mReq.Header.Add("Mcp-Method", "ping")
	mReq.Header.Add("Mcp-Method", "tools/call")
	mRec := httptest.NewRecorder()
	sm.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on smuggled Mcp-Method, got %d", mRec.Code)
	}

	// Duplicate Mcp-Session-Id headers must be rejected with 400.
	dupSidReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(pingBody))
	dupSidReq.Host = "127.0.0.1:30000"
	dupSidReq.Header.Set("Authorization", "Bearer "+tok1)
	dupSidReq.Header.Add("Mcp-Session-Id", "sess-a")
	dupSidReq.Header.Add("Mcp-Session-Id", "sess-b")
	dupSidRec := httptest.NewRecorder()
	sm.ServeHTTP(dupSidRec, dupSidReq)
	if dupSidRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate Mcp-Session-Id, got %d", dupSidRec.Code)
	}

	// Valid request strips Authorization header & propagates Traceparent.
	validTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	notifBody := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	nReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(notifBody))
	nReq.Host = "127.0.0.1:30000"
	nReq.Header.Set("Authorization", "Bearer "+tok1)
	nReq.Header.Set("Traceparent", "00-"+validTraceID+"-00f067aa0ba902b7-01")
	nRec := httptest.NewRecorder()
	sm.ServeHTTP(nRec, nReq)
	if nRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for notification, got %d %s",
			nRec.Code, nRec.Body.String())
	}
	if nReq.Header.Get("Authorization") != "" {
		t.Fatal("expected inbound Authorization header stripped from request")
	}
	if tp := nRec.Header().Get("Traceparent"); !strings.HasPrefix(tp, "00-"+validTraceID+"-") {
		t.Fatalf("expected preserved traceID in Traceparent, got %q", tp)
	}

	// Invalid W3C Traceparent values mint a fresh valid trace.
	for _, badTP := range []string{
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
	} {
		tid, sid, tp := parseOrMintTrace(badTP)
		if tid == strings.Repeat("0", 32) ||
			sid == strings.Repeat("0", 16) ||
			strings.HasPrefix(tp, "ff-") {
			t.Fatalf("parseOrMintTrace(%q) returned invalid trace (%s, %s, %s)",
				badTP, tid, sid, tp)
		}
	}

	// Mint session, enforce RequireSessionID, and verify 30m idle TTL.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	initReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(initBody))
	initReq.Host = "127.0.0.1:30000"
	initReq.Header.Set("Authorization", "Bearer "+tok1)
	initRec := httptest.NewRecorder()
	sm.ServeHTTP(initRec, initReq)
	sid := initRec.Header().Get("Mcp-Session-Id")

	cfg := h.getConfig()
	cfg.Server.RequireSessionID = true
	ping2 := `{"jsonrpc":"2.0","id":2,"method":"ping"}`
	noSidReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(ping2))
	noSidReq.Host = "127.0.0.1:30000"
	noSidReq.Header.Set("Authorization", "Bearer "+tok1)
	noSidRec := httptest.NewRecorder()
	sm.ServeHTTP(noSidRec, noSidReq)
	if noSidRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when RequireSessionID=true and header missing, got %d",
			noSidRec.Code)
	}

	now = now.Add(31 * time.Minute)
	ping3 := `{"jsonrpc":"2.0","id":3,"method":"ping"}`
	expReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(ping3))
	expReq.Host = "127.0.0.1:30000"
	expReq.Header.Set("Authorization", "Bearer "+tok1)
	expReq.Header.Set("Mcp-Session-Id", sid)
	expRec := httptest.NewRecorder()
	sm.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after session idle expiry, got %d", expRec.Code)
	}

	// Nil config/mux fails closed (500); nil receiver methods are no-ops.
	var nilHandler *HTTPHandler
	nilHandler.SetQuarantineCheck(nil)
	nilHandler.Register(sm)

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

func TestIngressQuarantineBlockAndInitializeRateLimit(t *testing.T) {
	h, tok1, _ := setupTestIngress(t)
	now := time.Unix(1_700_000_000, 0)
	h.now = func() time.Time { return now }

	quarantined := true
	h.SetQuarantineCheck(func(clientID string) bool {
		return quarantined && clientID == "c1"
	})

	sm := http.NewServeMux()
	h.Register(sm)

	initReq := func() *httptest.ResponseRecorder {
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:30000"
		req.Header.Set("Authorization", "Bearer "+tok1)
		rec := httptest.NewRecorder()
		sm.ServeHTTP(rec, req)
		return rec
	}

	// Quarantined client cannot initialize a fresh session.
	if rec := initReq(); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when client is quarantined, got %d", rec.Code)
	}

	// Once quarantine clears, initBurst=5 triggers 429 on 6th call.
	quarantined = false
	for i := 0; i < initBurst; i++ {
		if rec := initReq(); rec.Code != http.StatusOK {
			t.Fatalf("init burst %d: expected 200, got %d", i, rec.Code)
		}
	}
	if rec := initReq(); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exceeding initialize burst, got %d", rec.Code)
	}
}

func TestIngressConcurrentRequests(t *testing.T) {
	h, tok1, tok2 := setupTestIngress(t)
	sm := http.NewServeMux()
	h.Register(sm)

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	pingBody := `{"jsonrpc":"2.0","id":2,"method":"ping"}`

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tok := tok1
			if id%2 == 1 {
				tok = tok2
			}
			initReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(initBody))
			initReq.Host = "127.0.0.1:30000"
			initReq.Header.Set("Authorization", "Bearer "+tok)
			initRec := httptest.NewRecorder()
			sm.ServeHTTP(initRec, initReq)
			sid := initRec.Header().Get("Mcp-Session-Id")

			for i := 0; i < 10; i++ {
				req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(pingBody))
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
		payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"initialize","params":{}}`, i+1)
		rec := post("", payload)
		if rec.Code != http.StatusOK {
			t.Fatalf("initialize %d failed: %d (%s)", i, rec.Code, rec.Body.String())
		}
		sids = append(sids, rec.Header().Get("Mcp-Session-Id"))
	}

	h.sessMu.Lock()
	nSessions := len(h.sessions)
	h.sessMu.Unlock()
	if nSessions != maxSessionsPerClient {
		t.Fatalf("expected per-client ingress sessions capped at %d, got %d",
			maxSessionsPerClient, nSessions)
	}

	// Earliest session was evicted (404); newest session stays valid (200).
	recOld := post(sids[0], `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if recOld.Code != http.StatusNotFound {
		t.Fatalf("expected earliest evicted session to return 404, got %d", recOld.Code)
	}
	recNew := post(sids[len(sids)-1], `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if recNew.Code != http.StatusOK {
		t.Fatalf("expected newest session to return 200, got %d", recNew.Code)
	}
}
