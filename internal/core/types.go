package core

import (
	"encoding/json"
	"time"
)

type UpstreamState string

// UpstreamState -- describes state of upstream MCP servers
const (
	StateStopped    UpstreamState = "STOPPED"
	StateConnecting UpstreamState = "CONNECTING"
	StateHealthy    UpstreamState = "HEALTHY"
	StateDegraded   UpstreamState = "DEGRADED"
	StateFailed     UpstreamState = "FAILED"
)

// DecisionAction -- Action Decision for ??
type DecisionAction string

const (
	ActionAllow   DecisionAction = "ALLOW"
	ActionDeny    DecisionAction = "DENY"
	ActionSuspend DecisionAction = "SUSPEND"
	ActionMutate  DecisionAction = "MUTATE"
)

type Decision struct {
	Action DecisionAction
	Reason string
	Code   int // JSON-RPC error code id denied (e.g., -32001)
}

// CallContext -- travels with a single JSON-RPC call from ingress to upstream and back
type CallContext struct {
	TraceID      string
	ClientID     string
	Method       string // e.g., "tools/call", "tools/list"
	UpstreamName string // e.g., "github"
	ToolName     string // Unprefixed tool name, e.g., "search"
	RawRequest   json.RawMessage
	Labels       map[string]string
	StartTime    time.Time
}

// JSONRPCMessage -- represents a generic JSON-RPC 2.0 frame (request, response or notification)
type JSONRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"` // nil for notifications
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

type JSONRPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (m *JSONRPCMessage) IsNotification() bool {
	return len(m.ID) == 0 || string(m.ID) == "null"
}
