// Package mcpguard adapts Outpost's generic security inspector to MCP values.
//
// It extracts all text-bearing fields from requests and results, projects
// images through OCR, and applies Outpost's MCP policy:
//
//   - content results are blocked whole when any finding exists;
//   - descriptive metadata is replaced with a safe placeholder;
//   - structural metadata (names, URIs, schema keys and constraints) that is
//     flagged causes that tool/prompt/resource to be quarantined.
//
// The package has no policy off switch. A missing inspector or a detector
// failure produces a blocking decision.
package mcpguard

import (
	"context"
	"errors"

	"github.com/ADPer0705/outpost/internal/security"
)

// Placeholder is written over descriptive metadata that the detector flags.
const Placeholder = "[removed by Outpost security policy]"

var errNoInspector = errors.New("security inspector is not configured")

// Scanner inspects MCP protocol values.
type Scanner struct {
	inspector *security.Inspector
}

// New returns a Scanner. A nil inspector is accepted only so tests can verify
// fail-closed behavior; production wiring always supplies one.
func New(inspector *security.Inspector) *Scanner {
	return &Scanner{inspector: inspector}
}

// Inspector returns the underlying inspector for status reporting.
func (s *Scanner) Inspector() *security.Inspector {
	if s == nil {
		return nil
	}
	return s.inspector
}

// InspectRequest scans a client request payload.
func (s *Scanner) InspectRequest(ctx context.Context, payload any) security.Decision {
	return s.inspectContent(ctx, payload, ExtractRequest)
}

// InspectResult scans a result payload returned by an upstream or by one of
// Outpost's own tools.
func (s *Scanner) InspectResult(ctx context.Context, payload any) security.Decision {
	return s.inspectContent(ctx, payload, ExtractResult)
}

// InspectError scans an upstream or transport error string. Error text can be
// attacker-controlled and is treated as content, not as safe diagnostics.
func (s *Scanner) InspectError(ctx context.Context, err error) security.Decision {
	if err == nil {
		return security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	text := err.Error()
	return s.inspectContent(ctx, err, func(any) ([]security.Artifact, error) {
		if text == "" {
			return nil, nil
		}
		return []security.Artifact{{Path: "error", Kind: security.KindText, Text: text}}, nil
	})
}

func (s *Scanner) inspectContent(ctx context.Context, payload any, extract func(any) ([]security.Artifact, error)) security.Decision {
	if s == nil || s.inspector == nil {
		return security.Decision{
			Action: security.ActionBlock,
			Policy: security.PolicyPromptInjection,
			Reason: "security inspection unavailable",
			Error:  errNoInspector.Error(),
		}
	}
	artifacts, err := extract(payload)
	if err != nil {
		return security.Decision{
			Action: security.ActionBlock,
			Policy: security.PolicyPromptInjection,
			Reason: "security inspection unavailable",
			Error:  security.SanitizeDiagnostic(err.Error()),
		}
	}
	report, err := s.inspector.Scan(ctx, artifacts)
	decision := security.Decision{
		Policy:   security.PolicyPromptInjection,
		Scanned:  report.Scanned,
		Duration: report.Duration,
		Findings: report.Findings,
	}
	if err != nil {
		decision.Action = security.ActionBlock
		decision.Reason = "security inspection unavailable"
		decision.Error = security.SanitizeDiagnostic(err.Error())
		return decision
	}
	if report.Blocked() {
		decision.Action = security.ActionBlock
		decision.Reason = "content blocked by security policy"
		return decision
	}
	decision.Action = security.ActionAllow
	return decision
}

func (s *Scanner) inspectFields(ctx context.Context, fields []metaField) (security.Report, map[string]metaField, error) {
	byPath := make(map[string]metaField, len(fields))
	artifacts := make([]security.Artifact, 0, len(fields))
	for _, f := range fields {
		if f.text == "" {
			continue
		}
		byPath[f.path] = f
		artifacts = append(artifacts, security.Artifact{Path: f.path, Kind: security.KindText, Text: f.text})
	}
	if s == nil || s.inspector == nil {
		return security.Report{}, byPath, errNoInspector
	}
	report, err := s.inspector.Scan(ctx, artifacts)
	return report, byPath, err
}
