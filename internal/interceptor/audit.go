package interceptor

import (
	"context"
	"log/slog"

	"github.com/ADPer0705/outpost/internal/telemetry"
)

// AuditInterceptor writes every request/response pair, including blocked
// requests and Outpost's own tools, to the audit trail and updates request
// metrics. It never blocks a request.
type AuditInterceptor struct {
	audit   *telemetry.Audit
	metrics *telemetry.Metrics
	log     *slog.Logger
}

// NewAudit returns an audit interceptor. Any of the sinks may be nil.
func NewAudit(audit *telemetry.Audit, metrics *telemetry.Metrics, log *slog.Logger) *AuditInterceptor {
	return &AuditInterceptor{audit: audit, metrics: metrics, log: log}
}

// Name implements Interceptor.
func (a *AuditInterceptor) Name() string { return "audit" }

// write appends one record, reporting failures without blocking the request.
func (a *AuditInterceptor) write(ev telemetry.AuditEvent) {
	if a.audit == nil {
		return
	}
	if err := a.audit.Write(ev); err != nil && a.log != nil {
		a.log.Warn("writing audit trail", "error", err)
	}
}

// Before implements Interceptor.
func (a *AuditInterceptor) Before(ctx context.Context, ev *Event) error {
	a.write(telemetry.AuditEvent{
		Time:            ev.Time,
		Agent:           ev.Agent,
		AgentKind:       ev.AgentKind,
		Client:          ev.Client,
		Server:          ev.Server,
		Method:          ev.Method,
		Tool:            ev.Tool,
		Direction:       telemetry.DirectionClientToProxy,
		OK:              true,
		ProtocolVersion: ev.ProtocolVersion,
		SessionID:       ev.SessionID,
	})
	return nil
}

// After implements Interceptor.
func (a *AuditInterceptor) After(ctx context.Context, ev *Event) {
	status := "ok"
	if !ev.OK {
		status = "error"
	}
	direction := telemetry.DirectionUpstreamToProxy
	if ev.Internal || ev.Phase == PhaseBlocked {
		direction = telemetry.DirectionProxyToClient
	}
	rec := telemetry.AuditEvent{
		Time:            ev.Time,
		Agent:           ev.Agent,
		AgentKind:       ev.AgentKind,
		Client:          ev.Client,
		Server:          ev.Server,
		Method:          ev.Method,
		Tool:            ev.Tool,
		Direction:       direction,
		DurationMS:      ev.Duration.Milliseconds(),
		OK:              ev.OK,
		ProtocolVersion: ev.ProtocolVersion,
		SessionID:       ev.SessionID,
	}
	if ev.Err != nil {
		rec.Error = ev.Err.Error()
	}
	if ev.Decision.Action != "" {
		securityEvent := &telemetry.SecurityEvent{
			Decision:   string(ev.Decision.Action),
			Policy:     ev.Decision.Policy,
			Action:     string(ev.Decision.Action),
			Findings:   len(ev.Decision.Findings),
			DurationMS: ev.Decision.Duration.Milliseconds(),
			Error:      ev.Decision.Error,
		}
		if finding, ok := ev.Decision.HighestFinding(); ok {
			securityEvent.Category = finding.Category
			securityEvent.Detector = finding.Detector
			securityEvent.Label = finding.Label
			securityEvent.Score = finding.Score
			securityEvent.Path = finding.Path
			securityEvent.ContentSHA256 = finding.Hash
		}
		rec.Security = securityEvent
	}
	if ev.Authorization != nil {
		rec.Authorization = &telemetry.AuthorizationEvent{
			Decision: ev.Authorization.Decision,
			Source:   ev.Authorization.Source,
			Kind:     ev.Authorization.Kind,
			Server:   ev.Authorization.Server,
			Item:     ev.Authorization.Item,
		}
	}
	a.write(rec)
	if a.metrics != nil {
		labels := telemetry.Labels{
			"server": ev.Server,
			"method": ev.Method,
			"status": status,
		}
		if ev.Tool != "" {
			labels["tool"] = ev.Tool
		}
		a.metrics.IncCounter("outpost_requests_total",
			"Total MCP requests handled by Outpost.", labels)
		a.metrics.ObserveHistogram("outpost_request_duration_seconds",
			"Latency of MCP requests handled by Outpost in seconds.",
			telemetry.Labels{"server": ev.Server, "method": ev.Method},
			ev.Duration.Seconds())
	}
	if a.log != nil && ev.Err != nil {
		a.log.Warn("request failed",
			"server", ev.Server,
			"method", ev.Method,
			"tool", ev.Tool,
			"agent", ev.Agent,
			"error", ev.Err,
		)
	}
}
