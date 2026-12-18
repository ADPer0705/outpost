package ingress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/core"
)

// =============================================================================
// Strict JSON-RPC parsing
// =============================================================================

// ParseStrictJSONRPC parses and validates a single JSON-RPC 2.0 request or
// notification frame from raw.
//
// Used by [HTTPHandler] (`POST /mcp`). Rejects non-object JSON and malformed
// JSON (`-32700` / [core.ErrCodeParse]), as well as empty payloads, batch
// arrays (`[...]`), `jsonrpc != "2.0"`, non-scalar or float/exponential IDs
// (allowing only strings, ints, or null), and empty `method` values (`-32600` /
// [core.ErrCodeInvalidRequest]). On failure it returns a ready-to-serialize
// JSON-RPC error response preserving any valid scalar ID from the request.
func ParseStrictJSONRPC(raw []byte) (core.JSONRPCMessage, *core.JSONRPCMessage) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return core.JSONRPCMessage{}, strictErr(
			nil, core.ErrCodeInvalidRequest, "empty request body",
		)
	}
	if trimmed[0] == '[' {
		return core.JSONRPCMessage{}, strictErr(
			nil, core.ErrCodeInvalidRequest, "JSON-RPC batch requests are not supported",
		)
	}
	if trimmed[0] != '{' {
		return core.JSONRPCMessage{}, strictErr(
			nil, core.ErrCodeParse, "parse error: expected JSON-RPC object",
		)
	}

	var msg core.JSONRPCMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		return core.JSONRPCMessage{}, strictErr(
			nil, core.ErrCodeParse, "parse error: invalid JSON-RPC payload",
		)
	}

	if msg.JSONRPC != "2.0" {
		errMsg := fmt.Sprintf("invalid jsonrpc version %q: must be \"2.0\"", msg.JSONRPC)
		return core.JSONRPCMessage{}, strictErr(
			safeID(msg.ID), core.ErrCodeInvalidRequest, errMsg,
		)
	}

	if len(msg.ID) > 0 && !isValidScalarID(msg.ID) {
		return core.JSONRPCMessage{}, strictErr(
			nil, core.ErrCodeInvalidRequest,
			"invalid JSON-RPC id: must be string, integer, or null",
		)
	}

	if strings.TrimSpace(msg.Method) == "" {
		return core.JSONRPCMessage{}, strictErr(
			safeID(msg.ID), core.ErrCodeInvalidRequest, "invalid request: missing method",
		)
	}

	return msg, nil
}

// isValidScalarID reports whether raw is empty, null, a JSON string, or an
// integer JSON number without fractional or exponent parts.
func isValidScalarID(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return true
	}
	if s[0] == '"' {
		var str string
		return json.Unmarshal(raw, &str) == nil
	}
	// Reject objects, arrays, booleans, or fractional/exponent floats.
	if s[0] == '{' || s[0] == '[' || s == "true" || s == "false" {
		return false
	}
	if strings.ContainsAny(s, ".eE") {
		return false
	}
	var num int64
	return json.Unmarshal(raw, &num) == nil
}

// safeID echoes id when it is a valid scalar JSON-RPC ID and falls back to
// JSON `null` otherwise.
func safeID(id json.RawMessage) json.RawMessage {
	if len(id) > 0 && isValidScalarID(id) {
		return id
	}
	return json.RawMessage("null")
}

// strictErr constructs a JSON-RPC 2.0 error response frame with id, code, and
// msg, defaulting missing id values to JSON `null`.
func strictErr(id json.RawMessage, code int, msg string) *core.JSONRPCMessage {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &core.JSONRPCError{Code: code, Message: msg},
	}
}
