package core

import (
	"context"
	"encoding/json"
	"strings"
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

// DecisionAction -- Action Decision for interceptor verdicts
type DecisionAction string

const (
	ActionAllow   DecisionAction = "ALLOW"
	ActionDeny    DecisionAction = "DENY"
	ActionSuspend DecisionAction = "SUSPEND"
	ActionMutate  DecisionAction = "MUTATE"
)

// JSON-RPC 2.0 security and gateway error codes.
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

// BlastRadius represents the verified capability tier assigned by the schema compiler.
type BlastRadius string

const (
	Tier0Read        BlastRadius = "TIER_0_READ"
	Tier1Write       BlastRadius = "TIER_1_WRITE"
	Tier2Exec        BlastRadius = "TIER_2_EXEC"
	Tier3Destructive BlastRadius = "TIER_3_DESTRUCTIVE"
)

// Rank returns a numeric severity ordering from 0 (read) to 3 (destructive).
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

// ParseBlastRadius normalizes a string representation into a BlastRadius.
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

// Sensitivity represents the confidentiality axis in the IFC lattice.
type Sensitivity string

const (
	SensitivityPublic       Sensitivity = "PUBLIC"
	SensitivityInternal     Sensitivity = "INTERNAL"
	SensitivityConfidential Sensitivity = "CONFIDENTIAL"
	SensitivitySecret       Sensitivity = "SECRET"
)

// Rank returns a numeric ordering from 0 (public) to 3 (secret).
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

// ParseSensitivity parses a config/label sensitivity value.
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

// TrustLevel represents the integrity axis in the IFC lattice.
type TrustLevel string

const (
	TrustTrusted     TrustLevel = "TRUSTED"
	TrustSemiTrusted TrustLevel = "SEMI_TRUSTED"
	TrustUntrusted   TrustLevel = "UNTRUSTED"
)

// ParseTrustLevel parses a config trust value.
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
type SessionRiskState string

const (
	RiskClean      SessionRiskState = "CLEAN"
	RiskElevated   SessionRiskState = "ELEVATED"
	RiskQuarantine SessionRiskState = "QUARANTINE"
)

type Decision struct {
	Action      DecisionAction
	Reason      string
	Code        int // JSON-RPC error code if denied (e.g., -32001)
	RequiresOTP bool
}

// CallContext -- travels with a single JSON-RPC call from ingress to upstream and back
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

// SessionKey returns the composite per-(client, session) key used for stateful tracking.
func (c *CallContext) SessionKey() string {
	sid := c.SessionID
	if sid == "" {
		sid = "default:" + c.ClientID
	}
	return c.ClientID + "\x00" + sid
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

// IsRequest reports whether m is a JSON-RPC request frame expecting a response.
func (m *JSONRPCMessage) IsRequest() bool {
	return m.Method != "" && !m.IsNotification()
}

// IsResponse reports whether m is a JSON-RPC response frame (must have no method).
func (m *JSONRPCMessage) IsResponse() bool {
	return m.Method == "" && !m.IsNotification() && (len(m.Result) > 0 || m.Error != nil)
}

// RequestMeta carries per-request ingress metadata through context.Context.
type RequestMeta struct {
	SessionID      string
	TraceID        string
	SpanID         string
	TraceParent    string
	IdempotencyKey string
}

type requestMetaKey struct{}

// WithRequestMeta attaches RequestMeta to ctx.
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	return context.WithValue(ctx, requestMetaKey{}, meta)
}

// RequestMetaFromContext extracts RequestMeta from ctx, if present.
func RequestMetaFromContext(ctx context.Context) (RequestMeta, bool) {
	meta, ok := ctx.Value(requestMetaKey{}).(RequestMeta)
	return meta, ok
}
