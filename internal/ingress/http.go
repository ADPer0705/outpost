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

	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/multiplexer"
)

const (
	defaultMaxIngressBodyBytes = 4 * 1024 * 1024 // 4 MiB
	sessionIdleTTL             = 30 * time.Minute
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

	sessMu   sync.Mutex
	sessions map[string]*activeSession
}

// NewHTTPHandler constructs an [HTTPHandler] using getConfig for live hot-reloaded
// server/auth settings and mux to process validated MCP JSON-RPC requests.
func NewHTTPHandler(getConfig interceptor.ConfigProvider, mux *multiplexer.Multiplexer) *HTTPHandler {
	return &HTTPHandler{
		getConfig: getConfig,
		mux:       mux,
		sessions:  make(map[string]*activeSession),
	}
}

// Register mounts `GET /healthz`, `GET /mcp`, and `POST /mcp` onto serveMux.
//
// Called by `internal/daemon` when wiring the Streamable HTTP server.
func (h *HTTPHandler) Register(serveMux *http.ServeMux) {
	serveMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	serveMux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
		cfg := h.getConfig()
		if err := ValidateHostAndOrigin(r, cfg.Server.Listen, cfg.Server.AllowedHosts, cfg.Server.AllowedOrigins); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed: use POST /mcp", http.StatusMethodNotAllowed)
	})

	serveMux.HandleFunc("POST /mcp", h.handleMCP)
}

func (h *HTTPHandler) handleMCP(w http.ResponseWriter, r *http.Request) {
	cfg := h.getConfig()

	if err := ValidateHostAndOrigin(r, cfg.Server.Listen, cfg.Server.AllowedHosts, cfg.Server.AllowedOrigins); err != nil {
		writeJSONRPC(w, http.StatusForbidden, strictErr(nil, core.ErrCodeAuthOrPolicy, err.Error()))
		return
	}

	clientID, ok := h.authenticate(r.Header.Get("Authorization"))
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

	// Header consistency check (body remains authoritative).
	if hdrMethod := r.Header.Get("Mcp-Method"); hdrMethod != "" && msg.Method != hdrMethod {
		writeJSONRPC(w, http.StatusBadRequest, strictErr(safeID(msg.ID), core.ErrCodeInvalidRequest, "Mcp-Method header mismatch with JSON-RPC body"))
		return
	}

	// Strip inbound Authorization so downstream/upstream layers never access client credentials.
	r.Header.Del("Authorization")

	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if msg.Method == "initialize" {
		sessionID = h.mintSession(clientID)
		w.Header().Set("Mcp-Session-Id", sessionID)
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

func (h *HTTPHandler) mintSession(clientID string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	sid := hex.EncodeToString(b)

	now := time.Now()
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	for k, s := range h.sessions {
		if now.Sub(s.lastSeen) > sessionIdleTTL {
			delete(h.sessions, k)
		}
	}
	h.sessions[sid] = &activeSession{
		clientID: clientID,
		lastSeen: now,
	}
	return sid
}

func (h *HTTPHandler) validateSession(sessionID, clientID string) bool {
	now := time.Now()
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
	if len(parts) == 4 && len(parts[1]) == 32 && isHex(parts[1]) && len(parts[2]) == 16 && isHex(parts[2]) {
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

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

func (h *HTTPHandler) authenticate(authHeader string) (string, bool) {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if token == "" {
		return "", false
	}

	sum := sha256.Sum256([]byte(token))
	presented := "sha256:" + hex.EncodeToString(sum[:])

	cfg := h.getConfig()
	for _, c := range cfg.Auth.Clients {
		if subtle.ConstantTimeCompare([]byte(c.TokenHash), []byte(presented)) == 1 {
			return c.ID, true
		}
	}
	return "", false
}

func writeJSONRPC(w http.ResponseWriter, status int, msg *core.JSONRPCMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(msg)
}
