package ingress

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/multiplexer"
)

const maxIngressBodyBytes = 4 * 1024 * 1024 // 4 MiB

type HTTPHandler struct {
	getConfig interceptor.ConfigProvider
	mux       *multiplexer.Multiplexer
}

func NewHTTPHandler(getConfig interceptor.ConfigProvider, mux *multiplexer.Multiplexer) *HTTPHandler {
	return &HTTPHandler{
		getConfig: getConfig,
		mux:       mux,
	}
}

func (h *HTTPHandler) Register(serveMux *http.ServeMux) {
	serveMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// Standard MCP Streamable HTTP: 405 on GET tells clients to use stateless POST
	serveMux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "POST")
		http.Error(w, "SSE stream not opened; use POST /mcp", http.StatusMethodNotAllowed)
	})

	serveMux.HandleFunc("POST /mcp", h.handleMCP)
}

func (h *HTTPHandler) handleMCP(w http.ResponseWriter, r *http.Request) {
	clientID, ok := h.authenticate(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="outpost"`)
		writeJSONRPC(w, http.StatusUnauthorized, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &core.JSONRPCError{Code: -32001, Message: "unauthorized: invalid or missing bearer token"},
		})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxIngressBodyBytes))
	if err != nil {
		writeJSONRPC(w, http.StatusBadRequest, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &core.JSONRPCError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}

	// Optional fast-path header consistency check (matches Outpost ingress spec)
	if hdrMethod := r.Header.Get("Mcp-Method"); hdrMethod != "" {
		var peek struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(body, &peek) == nil && peek.Method != "" && peek.Method != hdrMethod {
			writeJSONRPC(w, http.StatusBadRequest, &core.JSONRPCMessage{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &core.JSONRPCError{Code: -32600, Message: "Mcp-Method header mismatch with JSON-RPC body"},
			})
			return
		}
	}

	resp, err := h.mux.HandleMessage(r.Context(), clientID, json.RawMessage(body))
	if err != nil {
		writeJSONRPC(w, http.StatusInternalServerError, &core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &core.JSONRPCError{Code: -32603, Message: err.Error()},
		})
		return
	}

	// JSON-RPC notifications return 202 Accepted with empty body
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	writeJSONRPC(w, http.StatusOK, resp)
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
