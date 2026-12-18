package core

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

// =============================================================================
// Lifecycle & verdicts
// =============================================================================

// UpstreamState describes the lifecycle/health state of an upstream MCP server.
//
// Used by internal/supervisor and internal/control to track and report upstream
// server readiness.
type UpstreamState string

// UpstreamState values representing the server lifecycle.
const (
	StateStopped    UpstreamState = "STOPPED"
	StateConnecting UpstreamState = "CONNECTING"
	StateHealthy    UpstreamState = "HEALTHY"
	StateDegraded   UpstreamState = "DEGRADED"
	StateFailed     UpstreamState = "FAILED"
)

// DecisionAction represents the verdict returned by an interceptor or policy
// stage.
//
// Used by internal/interceptor, internal/hitl, and internal/multiplexer to
// allow, block, pause for approval, or rewrite a call.
type DecisionAction string

// DecisionAction verdict constants.
const (
	ActionAllow   DecisionAction = "ALLOW"
	ActionDeny    DecisionAction = "DENY"
	ActionSuspend DecisionAction = "SUSPEND"
	ActionMutate  DecisionAction = "MUTATE"
)

// JSON-RPC 2.0 standard and Outpost security/gateway error codes.
//
// Used in [Decision.Code] and [JSONRPCError.Code] across internal/interceptor,
// internal/ingress, internal/multiplexer, internal/hitl, internal/tofu,
// internal/inspector, internal/taint, and internal/ratelimit.
const (
	ErrCodeParse               = -32700
	ErrCodeInvalidRequest      = -32600
	ErrCodeMethodNotFound      = -32601
	ErrCodeInvalidParams       = -32602
	ErrCodeInternal            = -32603
	ErrCodeAuthOrPolicy        = -32001
	ErrCodeUpstreamUnavailable = -32002
	ErrCodeUpstreamExec        = -32003
	ErrCodeResponseBlocked     = -32004
	ErrCodeTOFURugPull         = -32010
	ErrCodeArgInspection       = -32011
	ErrCodeTaintExfil          = -32012
	ErrCodeHITLRejected        = -32013
	ErrCodeRateOrLoop          = -32014
	ErrCodeBidirectional       = -32015
)

// =============================================================================
// Capability & IFC lattices
// =============================================================================

// BlastRadius represents the verified capability tier assigned to a tool by
// the schema compiler.
//
// Used by internal/compiler, internal/interceptor, internal/hitl, and
// internal/session to gate tool execution by potential impact.
type BlastRadius string

// BlastRadius tier constants ordered from lowest (read) to highest
// (destructive).
const (
	Tier0Read        BlastRadius = "TIER_0_READ"
	Tier1Write       BlastRadius = "TIER_1_WRITE"
	Tier2Exec        BlastRadius = "TIER_2_EXEC"
	Tier3Destructive BlastRadius = "TIER_3_DESTRUCTIVE"
)

// Rank returns a numeric severity ordering from 0 ([Tier0Read]) to 3
// ([Tier3Destructive]). Unrecognized values default to 0.
func (b BlastRadius) Rank() int {
	switch b {
	case Tier1Write:
		return 1
	case Tier2Exec:
		return 2
	case Tier3Destructive:
		return 3
	default:
		return 0
	}
}

// ParseBlastRadius normalizes a string representation (full tier name, short
// name like "READ", or numeric string "0"-"3", case-insensitive) into a
// [BlastRadius]. Returns ("", false) if s is not recognized.
func ParseBlastRadius(s string) (BlastRadius, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case string(Tier0Read), "READ", "0":
		return Tier0Read, true
	case string(Tier1Write), "WRITE", "1":
		return Tier1Write, true
	case string(Tier2Exec), "EXEC", "2":
		return Tier2Exec, true
	case string(Tier3Destructive), "DESTRUCTIVE", "3":
		return Tier3Destructive, true
	default:
		return "", false
	}
}

// Sensitivity represents the confidentiality axis in the Information Flow
// Control (IFC) lattice.
//
// Used by internal/taint, internal/dlp, internal/session, and internal/config
// to classify data sensitivity and prevent high-sensitivity leaks to low-trust
// or exfiltration sinks.
type Sensitivity string

// Sensitivity level constants ordered from lowest (public) to highest (secret).
const (
	SensitivityPublic       Sensitivity = "PUBLIC"
	SensitivityInternal     Sensitivity = "INTERNAL"
	SensitivityConfidential Sensitivity = "CONFIDENTIAL"
	SensitivitySecret       Sensitivity = "SECRET"
)

// Rank returns a numeric ordering from 0 ([SensitivityPublic]) to 3
// ([SensitivitySecret]). Unrecognized values default to 0.
func (s Sensitivity) Rank() int {
	switch s {
	case SensitivityInternal:
		return 1
	case SensitivityConfidential:
		return 2
	case SensitivitySecret:
		return 3
	default:
		return 0
	}
}

// ParseSensitivity parses a config or label sensitivity string
// (case-insensitive). Unlike [ParseBlastRadius] and [ParseTrustLevel],
// unrecognized values default to [SensitivityInternal] rather than returning
// an error/bool.
func ParseSensitivity(s string) Sensitivity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case string(SensitivityPublic):
		return SensitivityPublic
	case string(SensitivityInternal):
		return SensitivityInternal
	case string(SensitivityConfidential):
		return SensitivityConfidential
	case string(SensitivitySecret):
		return SensitivitySecret
	default:
		return SensitivityInternal
	}
}

// TrustLevel represents the integrity axis in the Information Flow Control
// (IFC) lattice.
//
// Used by internal/taint, internal/session, and internal/config to classify
// how trustworthy an upstream server or data source is.
type TrustLevel string

// TrustLevel constants ordered from highest integrity to lowest.
const (
	TrustTrusted     TrustLevel = "TRUSTED"
	TrustSemiTrusted TrustLevel = "SEMI_TRUSTED"
	TrustUntrusted   TrustLevel = "UNTRUSTED"
)

// ParseTrustLevel parses a config trust string (case-insensitive). Returns
// ("", false) if s is not recognized.
func ParseTrustLevel(s string) (TrustLevel, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case string(TrustTrusted):
		return TrustTrusted, true
	case string(TrustSemiTrusted):
		return TrustSemiTrusted, true
	case string(TrustUntrusted):
		return TrustUntrusted, true
	default:
		return "", false
	}
}

// SessionRiskState tracks the monotonic risk posture of an agent session.
//
// Used by internal/session and internal/interceptor; transitions only escalate
// (CLEAN -> ELEVATED -> QUARANTINE) within a session.
type SessionRiskState string

// SessionRiskState constants representing escalating session risk levels.
const (
	RiskClean      SessionRiskState = "CLEAN"
	RiskElevated   SessionRiskState = "ELEVATED"
	RiskQuarantine SessionRiskState = "QUARANTINE"
)

// =============================================================================
// Call & wire types
// =============================================================================

// Decision is the outcome of an interceptor or policy evaluation.
//
// Used by internal/interceptor stages and consumed by internal/multiplexer
// and internal/ingress to enforce allow, deny, suspend (HITL), or mutate.
type Decision struct {
	Action      DecisionAction
	Reason      string
	Code        int // JSON-RPC error code if denied (e.g., -32001)
	RequiresOTP bool
}

// CallContext carries per-call metadata, security labels, and compiled tool
// attributes from ingress through interceptor stages to upstream and back.
//
// Used by internal/ingress, internal/interceptor, internal/multiplexer,
// internal/session, internal/taint, internal/dlp, internal/hitl, and
// internal/audit.
type CallContext struct {
	TraceID             string
	SpanID              string
	TraceParent         string
	ClientID            string
	SessionID           string
	Method              string // e.g., "tools/call", "tools/list"
	UpstreamName        string // e.g., "github"
	ToolName            string // Unprefixed tool name, e.g., "search"
	Arguments           json.RawMessage
	RawRequest          json.RawMessage
	CompiledTier        BlastRadius
	ExfilSink           bool
	UpstreamTrust       TrustLevel
	UpstreamSensitivity Sensitivity
	DynamicSensitivity  Sensitivity
	Mutations           []string
	Labels              map[string]string
	StartTime           time.Time
}

// SessionKey returns the composite per-(client, session) key used for stateful
// tracking in internal/session and internal/taint.
//
// Uses a NUL byte ("\x00") separator to prevent collisions between ClientID and
// SessionID, and falls back to "default:" + ClientID when SessionID is empty.
// Returns "" if c is nil.
func (c *CallContext) SessionKey() string {
	if c == nil {
		return ""
	}
	sid := c.SessionID
	if sid == "" {
		sid = "default:" + c.ClientID
	}
	return c.ClientID + "\x00" + sid
}

// JSONRPCMessage represents a generic JSON-RPC 2.0 frame (request, response,
// or notification).
//
// Used by internal/ingress, internal/multiplexer, and internal/transport to
// decode, classify, and route MCP JSON-RPC traffic.
type JSONRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"` // nil for notifications
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

// JSONRPCError represents the error object in a JSON-RPC 2.0 error response.
type JSONRPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// hasID reports whether m carries a non-empty, non-null JSON-RPC id.
func (m *JSONRPCMessage) hasID() bool {
	if m == nil {
		return false
	}
	id := bytes.TrimSpace(m.ID)
	return len(id) > 0 && !bytes.Equal(id, []byte("null"))
}

// IsNotification reports whether m is a JSON-RPC notification (non-empty
// method, no non-null id, and not a response).
func (m *JSONRPCMessage) IsNotification() bool {
	if m == nil {
		return false
	}
	return m.Method != "" && !m.hasID() && !m.IsResponse()
}

// IsRequest reports whether m is a JSON-RPC request frame expecting a response.
func (m *JSONRPCMessage) IsRequest() bool {
	if m == nil {
		return false
	}
	return m.Method != "" && m.hasID()
}

// IsResponse reports whether m is a JSON-RPC response frame.
//
// Requires Method == "" so that a spoofed frame carrying both ID and Method
// is classified as a request rather than a response. Result responses require a
// non-null ID, while JSON-RPC 2.0 error responses may carry `"id": null`.
func (m *JSONRPCMessage) IsResponse() bool {
	if m == nil || m.Method != "" {
		return false
	}
	if m.Error != nil {
		return len(bytes.TrimSpace(m.ID)) > 0
	}
	if len(bytes.TrimSpace(m.Result)) > 0 {
		return m.hasID()
	}
	return false
}

// =============================================================================
// Request metadata context
// =============================================================================

// RequestMeta carries per-request ingress metadata through [context.Context].
//
// Attached at ingress (internal/ingress) via [WithRequestMeta] and extracted
// downstream via [RequestMetaFromContext].
type RequestMeta struct {
	SessionID      string
	TraceID        string
	SpanID         string
	TraceParent    string
	IdempotencyKey string
}

// requestMetaKey is an unexported, zero-size context key type for storing
// [RequestMeta] in [context.Context] without colliding with keys from other
// packages.
type requestMetaKey struct{}

// WithRequestMeta attaches meta to ctx and returns the derived context.
//
// Used by internal/ingress to propagate per-request trace and session metadata.
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestMetaKey{}, meta)
}

// RequestMetaFromContext extracts [RequestMeta] from ctx, returning
// (meta, true) if present or (RequestMeta{}, false) otherwise.
func RequestMetaFromContext(ctx context.Context) (RequestMeta, bool) {
	if ctx == nil {
		return RequestMeta{}, false
	}
	meta, ok := ctx.Value(requestMetaKey{}).(RequestMeta)
	return meta, ok
}
