package control

import (
	"time"

	"github.com/ADPer0705/outpost/internal/core"
)

// =============================================================================
// Daemon & upstream views
// =============================================================================

// DaemonStatus summarizes the live state of a running Outpost proxy daemon and
// all supervised upstream MCP servers.
//
// Returned by [Controller.Status], served by `GET /v1/status`, and consumed by
// [Client.Status] for `outpost status`.
type DaemonStatus struct {
	Version    string           `json:"version"`
	PID        int              `json:"pid"`
	UptimeSec  int64            `json:"uptime_sec"`
	ListenAddr string           `json:"listen_addr"`
	SocketPath string           `json:"socket_path"`
	Upstreams  []UpstreamStatus `json:"upstreams"`
}

// UpstreamStatus describes the runtime health, transport, and supervision
// counters for a single configured upstream MCP server.
//
// Constructed by `internal/supervisor` (`Supervisor.Snapshot`), embedded in
// [DaemonStatus], returned by [Controller.Upstreams] (`GET /v1/upstreams`),
// and rendered by [Client.Upstreams] (`outpost upstream ls`) and
// `outpost status`.
type UpstreamStatus struct {
	Name      string             `json:"name"`
	Transport string             `json:"transport"`
	State     core.UpstreamState `json:"state"`
	// PID is the OS process ID for running stdio upstreams, or 0 for HTTP
	// upstreams and stopped/unhealthy processes.
	PID           int        `json:"pid,omitempty"`
	ToolCount     int        `json:"tool_count"`
	RestartCount  int        `json:"restart_count"`
	LastError     string     `json:"last_error,omitempty"`
	LastHealthyAt *time.Time `json:"last_healthy_at,omitempty"`
}

// =============================================================================
// Policy & TOFU types
// =============================================================================

// PolicyCheckResponse reports the outcome of evaluating a client's access
// policy for a target upstream tool.
//
// Produced by `internal/interceptor` (`EvaluatePolicy` and
// `EvaluatePolicyWithTier`) and rendered by `internal/cli` (`outpost policy
// check`). This type is evaluated offline from loaded config and is not
// exposed as an HTTP route on [Server].
type PolicyCheckResponse struct {
	// Allowed is true for both "allow" and "ask" actions; callers that need to
	// distinguish unconditional allow from HITL gating should inspect Action.
	Allowed bool   `json:"allowed"`
	Action  string `json:"action,omitempty"`
	Profile string `json:"profile"`
	Rule    string `json:"matched_rule"`
	Reason  string `json:"reason"`
}

// TOFUPin is the control-plane representation of a Trust On First Use (TOFU)
// pinned MCP tool definition from `internal/tofu`.
//
// Built by `internal/daemon` (`Daemon.ListTOFU`) from `tofu.PinRecord`, served
// by `GET /v1/tofu`, and consumed by [Client.ListTOFU] (`outpost tofu ls`).
type TOFUPin struct {
	Upstream string `json:"upstream"`
	Tool     string `json:"tool"`
	// Status is the pin's trust state ("trusted" or "quarantined").
	Status string `json:"status"`
	// CanonicalHash is the hex SHA-256 digest of the canonicalized envelope.
	CanonicalHash       string     `json:"canonical_hash"`
	PendingHash         string     `json:"pending_hash,omitempty"`
	Tier                string     `json:"tier,omitempty"`
	ExfilSink           bool       `json:"exfil_sink,omitempty"`
	LyingHint           bool       `json:"lying_hint,omitempty"`
	QuarantineReason    string     `json:"quarantine_reason,omitempty"`
	FirstSeen           *time.Time `json:"first_seen,omitempty"`
	UpdatedAt           *time.Time `json:"updated_at,omitempty"`
	CompilerReasons     []string   `json:"compiler_reasons,omitempty"`
	DeclaredReadOnly    *bool      `json:"declared_read_only,omitempty"`
	DeclaredDestructive *bool      `json:"declared_destructive,omitempty"`
}

// TOFUActionRequest is the JSON request body accepted by
// `POST /v1/tofu/{action}`.
//
// Tool carries the qualified `"<upstream>__<tool>"` name for `approve` and
// `revoke`; Upstream optionally scopes `reset` to a single upstream (empty
// resets all pinned tools). Sent by [Client.ApproveTOFU], [Client.RevokeTOFU],
// and [Client.ResetTOFU].
type TOFUActionRequest struct {
	Tool     string `json:"tool,omitempty"`
	Upstream string `json:"upstream,omitempty"`
}

// =============================================================================
// Approval & session types
// =============================================================================

// PendingApprovalView is the redacted control-plane snapshot of a suspended
// Human-In-The-Loop (HITL) tool invocation awaiting operator approval.
//
// Constructed by `internal/hitl` (`Gate.WaitApproval` / `Gate.List`) and used
// for desktop notifications, `GET /v1/approvals`, and [Client.ListApprovals]
// (`outpost approval ls`).
type PendingApprovalView struct {
	ID        string `json:"id"`
	TraceID   string `json:"trace_id"`
	ClientID  string `json:"client_id"`
	SessionID string `json:"session_id"`
	Upstream  string `json:"upstream"`
	Tool      string `json:"tool"`
	// RedactedArgs holds DLP-scrubbed, truncated (max 1024 B) arguments.
	RedactedArgs string `json:"redacted_args,omitempty"`
	Tier         string `json:"tier"`
	Reason       string `json:"reason"`
	// RequiresOTP indicates whether approving this call requires an RFC 6238
	// TOTP code (typically for TIER_3_DESTRUCTIVE operations).
	RequiresOTP bool      `json:"requires_otp"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// ApprovalDecisionRequest is the JSON request body for
// `POST /v1/approvals/{id}/decide`, sent by [Client.DecideApproval] (`outpost
// approval allow` and `outpost approval deny`).
type ApprovalDecisionRequest struct {
	Approve bool   `json:"approve"`
	OTP     string `json:"otp,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// SessionView summarizes an active client session's monotonic risk score,
// state machine status, and information-flow-control (IFC) taint posture.
//
// Built by `internal/daemon` (`Daemon.ListSessions`) from `internal/session`
// snapshots, served by `GET /v1/sessions`, and consumed by
// [Client.ListSessions] (`outpost session ls`).
type SessionView struct {
	// SessionKey is the composite internal key ("<clientID>:<sessionID>").
	SessionKey string `json:"session_key"`
	ClientID   string `json:"client_id"`
	// SessionID is the client-facing MCP session identifier.
	SessionID              string    `json:"session_id"`
	RiskScore              float64   `json:"risk_score"`
	State                  string    `json:"state"`
	UntrustedInputIngested bool      `json:"untrusted_input_ingested"`
	MaxSensitivityRead     string    `json:"max_sensitivity_read"`
	PostUntrustedSinkCalls int       `json:"post_untrusted_sink_calls"`
	LastActivity           time.Time `json:"last_activity"`
}
