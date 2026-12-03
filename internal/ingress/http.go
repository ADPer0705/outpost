package ingress

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"golang.org/x/time/rate"
)

const (
	defaultMaxIngressBodyBytes = 4 * 1024 * 1024 // 4 MiB
	sessionIdleTTL             = 30 * time.Minute
	maxIngressSessions         = 1024
	maxSessionsPerClient       = 64
	initRatePerSec             = 2.0
	initBurst                  = 5
	maxInitLimiters            = 1024
)

type activeSession struct {
	clientID string
	lastSeen time.Time
}

// HTTPHandler serves MCP Streamable HTTP ingress with Host/Origin protection,
// constant-time bearer authentication, hard body ceilings, strict scalar
// JSON-RPC validation, client-bound `Mcp-Session-Id` sessions, and W3C
// Traceparent correlation.
//
// Constructed by `internal/daemon` via [NewHTTPHandler] and safe for
// concurrent use by `net/http` server goroutines.
type HTTPHandler struct {
	getConfig interceptor.ConfigProvider
	mux       *multiplexer.Multiplexer
	now       func() time.Time

	sessMu              sync.Mutex
	sessions            map[string]*activeSession
	initLimiters        map[string]*rate.Limiter
	isClientQuarantined func(clientID string) bool
}

// NewHTTPHandler constructs an [HTTPHandler] using getConfig for live hot-reloaded
// server/auth settings and mux to process validated MCP JSON-RPC requests.
func NewHTTPHandler(getConfig interceptor.ConfigProvider, mux *multiplexer.Multiplexer) *HTTPHandler {
	return &HTTPHandler{
		getConfig:    getConfig,
		mux:          mux,
		now:          time.Now,
		sessions:     make(map[string]*activeSession),
		initLimiters: make(map[string]*rate.Limiter),
	}
}

// SetQuarantineCheck attaches a callback reporting whether clientID currently
// has a quarantined session, blocking fresh `initialize` session resets until
// an operator runs `outpost session reset`. Nil-receiver safe.
func (h *HTTPHandler) SetQuarantineCheck(fn func(clientID string) bool) {
	if h == nil {
		return
	}
	h.sessMu.Lock()
	h.isClientQuarantined = fn
	h.sessMu.Unlock()
}

// Register mounts `GET /healthz`, `GET /mcp`, and `POST /mcp` onto serveMux.
//
// Called by `internal/daemon` when wiring the Streamable HTTP server.
func (h *HTTPHandler) Register(serveMux *http.ServeMux) {
	if h == nil || serveMux == nil {
		return
	}
	serveMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	serveMux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
		cfg := h.configSnapshot()
		if cfg == nil {
			http.Error(w, "ingress configuration unavailable", http.StatusInternalServerError)
			return
		}
		if err := ValidateHostAndOrigin(r, cfg.Server.Listen, cfg.Server.AllowedHosts, cfg.Server.AllowedOrigins); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed: use POST /mcp", http.StatusMethodNotAllowed)
	})

	serveMux.HandleFunc("POST /mcp", h.handleMCP)
}

func (h *HTTPHandler) configSnapshot() *config.Config {
	if h == nil || h.getConfig == nil {
		return nil
	}
	return h.getConfig()
}

func (h *HTTPHandler) handleMCP(w http.ResponseWriter, r *http.Request) {
	cfg := h.configSnapshot()
	if cfg == nil || h.mux == nil {
		writeJSONRPC(w, http.StatusInternalServerError, strictErr(nil, core.ErrCodeInternal, "ingress handler unavailable"))
		return
	}

	if err := ValidateHostAndOrigin(r, cfg.Server.Listen, cfg.Server.AllowedHosts, cfg.Server.AllowedOrigins); err != nil {
		writeJSONRPC(w, http.StatusForbidden, strictErr(nil, core.ErrCodeAuthOrPolicy, err.Error()))
		return
	}

	clientID, ok := h.authenticate(cfg, r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="outpost"`)
		writeJSONRPC(w, http.StatusUnauthorized, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &core.JSONRPCError{Code: core.ErrCodeAuthOrPolicy, Message: "unauthorized: invalid or missing bearer token"},
		})
		return
	}

	maxBytes := cfg.Server.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxIngressBodyBytes
	}

	// Enforce hard request size ceiling (413 rather than silent truncation).
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONRPC(w, http.StatusRequestEntityTooLarge, strictErr(nil, core.ErrCodeInvalidRequest, fmt.Sprintf("request body exceeds %d bytes", maxBytes)))
			return
		}
		writeJSONRPC(w, http.StatusBadRequest, strictErr(nil, core.ErrCodeParse, "failed to read request body"))
		return
	}

	msg, errResp := ParseStrictJSONRPC(body)
	if errResp != nil {
		writeJSONRPC(w, http.StatusBadRequest, errResp)
		return
	}

	// Header consistency check (body remains authoritative; inspect all values).
	for _, hdrMethod := range r.Header.Values("Mcp-Method") {
		if hdrMethod != "" && msg.Method != hdrMethod {
			writeJSONRPC(w, http.StatusBadRequest, strictErr(safeID(msg.ID), core.ErrCodeInvalidRequest, "Mcp-Method header mismatch with JSON-RPC body"))
			return
		}
	}

	// Strip inbound Authorization so downstream/upstream layers never access client credentials.
	r.Header.Del("Authorization")

	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if msg.Method == "initialize" {
		if h.hasQuarantinedClient(clientID) {
			writeJSONRPC(w, http.StatusForbidden, strictErr(safeID(msg.ID), core.ErrCodeAuthOrPolicy, "client has a quarantined session; run 'outpost session reset' before initializing a new session"))
			return
		}
		if !h.allowInitialize(clientID) {
			writeJSONRPC(w, http.StatusTooManyRequests, strictErr(safeID(msg.ID), core.ErrCodeRateOrLoop, "initialize rate limit exceeded"))
			return
		}
		if sessionID != "" && h.validateSession(sessionID, clientID) {
			w.Header().Set("Mcp-Session-Id", sessionID)
		} else {
			var minted bool
			sessionID, minted = h.mintSession(clientID)
			if !minted {
				writeJSONRPC(w, http.StatusTooManyRequests, strictErr(safeID(msg.ID), core.ErrCodeRateOrLoop, "too many active sessions"))
				return
			}
			w.Header().Set("Mcp-Session-Id", sessionID)
		}
	} else if sessionID != "" {
		if !h.validateSession(sessionID, clientID) {
			writeJSONRPC(w, http.StatusNotFound, strictErr(safeID(msg.ID), core.ErrCodeAuthOrPolicy, "unknown or unauthorized Mcp-Session-Id"))
			return
		}
	} else {
		if cfg.Server.RequireSessionID {
			writeJSONRPC(w, http.StatusBadRequest, strictErr(safeID(msg.ID), core.ErrCodeInvalidRequest, "missing required Mcp-Session-Id header"))
			return
		}
		sessionID = "default:" + clientID
	}

	traceID, spanID, traceParent := parseOrMintTrace(r.Header.Get("Traceparent"))
	w.Header().Set("Traceparent", traceParent)

	ctx := core.WithRequestMeta(r.Context(), core.RequestMeta{
		SessionID:      sessionID,
		TraceID:        traceID,
		SpanID:         spanID,
		TraceParent:    traceParent,
		IdempotencyKey: strings.TrimSpace(r.Header.Get("X-Idempotency-Key")),
	})

	resp, err := h.mux.HandleMessage(ctx, clientID, json.RawMessage(body))
	if err != nil {
		writeJSONRPC(w, http.StatusInternalServerError, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      safeID(msg.ID),
			Error:   &core.JSONRPCError{Code: core.ErrCodeInternal, Message: err.Error()},
		})
		return
	}

	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	writeJSONRPC(w, http.StatusOK, resp)
}

func (h *HTTPHandler) nowTime() time.Time {
	if h != nil && h.now != nil {
		return h.now()
	}
	return time.Now()
}

func (h *HTTPHandler) hasQuarantinedClient(clientID string) bool {
	h.sessMu.Lock()
	fn := h.isClientQuarantined
	h.sessMu.Unlock()
	return fn != nil && fn(clientID)
}

func (h *HTTPHandler) allowInitialize(clientID string) bool {
	now := h.nowTime()
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	if h.initLimiters == nil {
		h.initLimiters = make(map[string]*rate.Limiter)
	}
	lim, ok := h.initLimiters[clientID]
	if !ok {
		if len(h.initLimiters) >= maxInitLimiters {
			for k := range h.initLimiters {
				delete(h.initLimiters, k)
				break
			}
		}
		lim = rate.NewLimiter(rate.Limit(initRatePerSec), initBurst)
		h.initLimiters[clientID] = lim
	}
	return lim.AllowN(now, 1)
}

func (h *HTTPHandler) mintSession(clientID string) (string, bool) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	sid := hex.EncodeToString(b)

	now := h.nowTime()
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	if h.sessions == nil {
		h.sessions = make(map[string]*activeSession)
	}
	for k, s := range h.sessions {
		if now.Sub(s.lastSeen) > sessionIdleTTL {
			delete(h.sessions, k)
		}
	}

	var (
		clientCount      int
		clientOldestKey  string
		clientOldestTime time.Time
	)
	for k, s := range h.sessions {
		if s.clientID != clientID {
			continue
		}
		clientCount++
		if clientOldestKey == "" || s.lastSeen.Before(clientOldestTime) {
			clientOldestKey = k
			clientOldestTime = s.lastSeen
		}
	}

	if clientCount >= maxSessionsPerClient || len(h.sessions) >= maxIngressSessions {
		if clientOldestKey == "" {
			return "", false
		}
		delete(h.sessions, clientOldestKey)
		if len(h.sessions) >= maxIngressSessions {
			return "", false
		}
	}
	h.sessions[sid] = &activeSession{
		clientID: clientID,
		lastSeen: now,
	}
	return sid, true
}

func (h *HTTPHandler) validateSession(sessionID, clientID string) bool {
	now := h.nowTime()
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	sess, ok := h.sessions[sessionID]
	if !ok || sess.clientID != clientID || now.Sub(sess.lastSeen) > sessionIdleTTL {
		if ok && now.Sub(sess.lastSeen) > sessionIdleTTL {
			delete(h.sessions, sessionID)
		}
		return false
	}
	sess.lastSeen = now
	return true
}

func parseOrMintTrace(hdr string) (traceID, spanID, traceParent string) {
	spanID = randomHex(8)
	parts := strings.Split(strings.TrimSpace(hdr), "-")
	if len(parts) == 4 &&
		len(parts[0]) == 2 && isHex(parts[0]) && !strings.EqualFold(parts[0], "ff") &&
		len(parts[1]) == 32 && isHex(parts[1]) && !isAllZero(parts[1]) &&
		len(parts[2]) == 16 && isHex(parts[2]) && !isAllZero(parts[2]) {
		traceID = strings.ToLower(parts[1])
		flags := parts[3]
		if len(flags) != 2 || !isHex(flags) {
			flags = "01"
		}
		traceParent = fmt.Sprintf("00-%s-%s-%s", traceID, spanID, strings.ToLower(flags))
		return traceID, spanID, traceParent
	}
	traceID = randomHex(16)
	traceParent = fmt.Sprintf("00-%s-%s-01", traceID, spanID)
	return traceID, spanID, traceParent
}

func isAllZero(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

func (h *HTTPHandler) authenticate(cfg *config.Config, authHeader string) (string, bool) {
	const prefix = "Bearer "
	if cfg == nil || len(authHeader) < len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(authHeader[len(prefix):])
	if token == "" {
		return "", false
	}

	sum := sha256.Sum256([]byte(token))
	presented := "sha256:" + hex.EncodeToString(sum[:])

	var matchedID string
	matched := false
	for _, c := range cfg.Auth.Clients {
		if subtle.ConstantTimeCompare([]byte(c.TokenHash), []byte(presented)) == 1 && !matched {
			matchedID = c.ID
			matched = true
		}
	}
	return matchedID, matched
}

func writeJSONRPC(w http.ResponseWriter, status int, msg *core.JSONRPCMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(msg)
}
