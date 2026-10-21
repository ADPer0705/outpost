package interceptor

import (
	"context"
	"errors"
	"log/slog"

	"github.com/ADPer0705/outpost/internal/security"
	"github.com/ADPer0705/outpost/internal/security/mcpguard"
	"github.com/ADPer0705/outpost/internal/telemetry"
)

// ErrPromptInjectionBlocked is returned to the gateway when a request or
// result is refused. The message is deliberately generic; detector details are
// recorded in logs, metrics and the audit trail instead of being echoed to the
// agent.
var ErrPromptInjectionBlocked = errors.New("blocked by prompt-injection security policy")

// SecurityInterceptor enforces Outpost's mandatory prompt-injection policy on
// both client requests and upstream results. It must be the first interceptor
// in the chain so the audit interceptor records its final decision.
type SecurityInterceptor struct {
	scanner *mcpguard.Scanner
	metrics *telemetry.Metrics
	bus     *telemetry.Bus
	log     *slog.Logger
}

// NewSecurity returns a prompt-injection security interceptor.
func NewSecurity(scanner *mcpguard.Scanner, metrics *telemetry.Metrics, bus *telemetry.Bus, log *slog.Logger) *SecurityInterceptor {
	return &SecurityInterceptor{scanner: scanner, metrics: metrics, bus: bus, log: log}
}

// Name implements Interceptor.
func (s *SecurityInterceptor) Name() string { return "prompt-injection" }

// Before implements Interceptor. It scans the client request and blocks it
// before it reaches an upstream on any finding or inspection failure.
func (s *SecurityInterceptor) Before(ctx context.Context, ev *Event) error {
	if ev.Phase != PhaseClientRequest {
		return nil
	}
	ev.Decision = s.scanner.InspectRequest(ctx, ev.Payload)
	if !ev.Decision.Blocked() {
		s.observe(ev, "request", ev.Decision)
		return nil
	}
	return ErrPromptInjectionBlocked
}

// After implements Interceptor. For upstream results it scans the typed payload
// and records a blocking decision; PhaseBlocked events are recorded once from
// the decision set in Before.
func (s *SecurityInterceptor) After(ctx context.Context, ev *Event) {
	switch ev.Phase {
	case PhaseBlocked:
		if ev.Decision.Action == "" {
			return
		}
		s.observe(ev, "request", ev.Decision)
	case PhaseUpstreamResult:
		ev.Decision = s.scanner.InspectResult(ctx, ev.Payload)
		// Error strings are also model-visible content. Scan them separately so
		// a poisoned upstream error cannot bypass result enforcement.
		if !ev.Decision.Blocked() && ev.Err != nil {
			errorDecision := s.scanner.InspectError(ctx, ev.Err)
			if errorDecision.Blocked() {
				ev.Decision = errorDecision
			}
		}
		if ev.Decision.Blocked() {
			ev.OK = false
			ev.Err = ErrPromptInjectionBlocked
		}
		s.observe(ev, "result", ev.Decision)
	}
}

func (s *SecurityInterceptor) observe(ev *Event, phase string, decision security.Decision) {
	outcome := "allowed"
	if decision.Blocked() {
		outcome = "blocked"
		if decision.Error != "" && len(decision.Findings) == 0 {
			outcome = "error"
		}
	}
	if s.metrics != nil {
		labels := telemetry.Labels{
			"policy":  security.PolicyPromptInjection,
			"phase":   phase,
			"outcome": outcome,
		}
		s.metrics.IncCounter("outpost_security_scans_total",
			"Content scans performed by Outpost security policies.", labels)
		s.metrics.ObserveHistogram("outpost_security_scan_duration_seconds",
			"Latency of Outpost security scans in seconds.",
			telemetry.Labels{"policy": security.PolicyPromptInjection, "phase": phase},
			decision.Duration.Seconds())
		for _, finding := range decision.Findings {
			s.metrics.IncCounter("outpost_security_findings_total",
				"Security findings recorded by Outpost.",
				telemetry.Labels{
					"policy":   security.PolicyPromptInjection,
					"category": finding.Category,
				})
		}
		if decision.Blocked() {
			s.metrics.IncCounter("outpost_security_blocks_total",
				"Requests and results blocked by an Outpost security policy.",
				telemetry.Labels{"policy": security.PolicyPromptInjection, "phase": phase})
		}
	}
	if !decision.Blocked() {
		return
	}

	finding, hasFinding := decision.HighestFinding()
	fields := []any{
		"agent", ev.Agent,
		"client", ev.Client,
		"server", ev.Server,
		"method", ev.Method,
		"tool", ev.Tool,
		"phase", phase,
		"scanned", decision.Scanned,
	}
	if hasFinding {
		fields = append(fields,
			"category", finding.Category,
			"path", finding.Path,
			"detector", finding.Detector,
			"label", finding.Label,
			"score", finding.Score,
			"hash", finding.Hash,
		)
	}
	if decision.Error != "" {
		fields = append(fields, "error", decision.Error)
	}
	if s.log != nil {
		s.log.Warn("security policy blocked content", fields...)
	}
	if s.bus != nil {
		data := map[string]any{
			"policy":      security.PolicyPromptInjection,
			"phase":       phase,
			"action":      string(decision.Action),
			"agent":       ev.Agent,
			"client":      ev.Client,
			"server":      ev.Server,
			"method":      ev.Method,
			"tool":        ev.Tool,
			"scanned":     decision.Scanned,
			"duration_ms": decision.Duration.Milliseconds(),
		}
		if hasFinding {
			data["category"] = finding.Category
			data["path"] = finding.Path
			data["detector"] = finding.Detector
			data["label"] = finding.Label
			data["score"] = finding.Score
			data["hash"] = finding.Hash
		}
		if decision.Error != "" {
			data["error"] = decision.Error
		}
		s.bus.Publish(telemetry.EventSecurityFinding, data)
	}
}
