package control

import (
	"time"

	"github.com/ADPer0705/outpost/internal/core"
)

// DaemonStatus -- Status of a running daemon
type DaemonStatus struct {
	Version    string           `json:"version"`
	PID        int              `json:"pid"`
	UptimeSec  int64            `json:"uptime_sec"`
	ListenAddr string           `json:"listen_addr"`
	SocketPath string           `json:"socket_path"`
	Upstreams  []UpstreamStatus `json:"upstreams"`
}

// UpstreamStatus -- Status of an upstream MCP server
type UpstreamStatus struct {
	Name          string             `json:"name"`
	Transport     string             `json:"transport"`
	State         core.UpstreamState `json:"state"`
	PID           int                `json:"pid,omitempty"`
	ToolCount     int                `json:"tool_count"`
	RestartCount  int                `json:"restart_count"`
	LastError     string             `json:"last_error,omitempty"`
	LastHealthyAt *time.Time         `json:"last_healthy_at,omitempty"`
}

// Policy Check -- request and response bodies
type PolicyCheckRequest struct {
	ClientID string `json:"client_id"`
	Upstream string `json:"upstream"`
	Tool     string `json:"tool"`
}

type PolicyCheckResponse struct {
	Allowed bool   `json:"allowed"`
	Action  string `json:"action,omitempty"`
	Profile string `json:"profile"`
	Rule    string `json:"matched_rule"`
	Reason  string `json:"reason"`
}

// TOFUPin is the control-plane representation of a pinned tool definition.
type TOFUPin struct {
	Upstream         string `json:"upstream"`
	Tool             string `json:"tool"`
	Status           string `json:"status"`
	CanonicalHash    string `json:"canonical_hash"`
	Tier             string `json:"tier,omitempty"`
	ExfilSink        bool   `json:"exfil_sink,omitempty"`
	LyingHint        bool   `json:"lying_hint,omitempty"`
	QuarantineReason string `json:"quarantine_reason,omitempty"`
}

type TOFUActionRequest struct {
	Tool     string `json:"tool,omitempty"`
	Upstream string `json:"upstream,omitempty"`
}

// PendingApprovalView is the control-plane view of one suspended HITL call.
type PendingApprovalView struct {
	ID           string    `json:"id"`
	TraceID      string    `json:"trace_id"`
	ClientID     string    `json:"client_id"`
	SessionID    string    `json:"session_id"`
	Upstream     string    `json:"upstream"`
	Tool         string    `json:"tool"`
	RedactedArgs string    `json:"redacted_args,omitempty"`
	Tier         string    `json:"tier"`
	Reason       string    `json:"reason"`
	RequiresOTP  bool      `json:"requires_otp"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type ApprovalDecisionRequest struct {
	Approve bool   `json:"approve"`
	OTP     string `json:"otp,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// SessionView describes one active client session's monotonic risk and IFC posture.
type SessionView struct {
	SessionKey             string    `json:"session_key"`
	ClientID               string    `json:"client_id"`
	SessionID              string    `json:"session_id"`
	RiskScore              float64   `json:"risk_score"`
	State                  string    `json:"state"`
	UntrustedInputIngested bool      `json:"untrusted_input_ingested"`
	MaxSensitivityRead     string    `json:"max_sensitivity_read"`
	PostUntrustedSinkCalls int       `json:"post_untrusted_sink_calls"`
	LastActivity           time.Time `json:"last_activity"`
}
