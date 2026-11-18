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
	Profile string `json:"profile"`
	Rule    string `json:"matched_rule"`
	Reason  string `json:"reason"`
}
