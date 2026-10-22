// Package interceptor defines the policy seam through which every MCP request
// and response passes, including Outpost's own discovery tools.
//
// Version 1 runs mandatory prompt-injection inspection before auditing. Later
// security work (taint tracking, sandbox capability checks, multi-turn
// correlation) plugs into the same chain: an interceptor may inspect an Event,
// annotate it, or return an error from Before to block a request outright.
package interceptor

import (
	"context"
	"time"

	"github.com/ADPer0705/outpost/internal/security"
)

// Phase identifies where in the request lifecycle an event is emitted.
type Phase int

const (
	// PhaseClientRequest is emitted for a request arriving from an agent,
	// before it is forwarded upstream.
	PhaseClientRequest Phase = iota
	// PhaseUpstreamResult is emitted after the upstream responds (or fails).
	PhaseUpstreamResult
	// PhaseBlocked is emitted when an interceptor rejects a request before it
	// reaches an upstream.
	PhaseBlocked
)

func (p Phase) String() string {
	switch p {
	case PhaseClientRequest:
		return "client_request"
	case PhaseUpstreamResult:
		return "upstream_result"
	case PhaseBlocked:
		return "blocked"
	default:
		return "unknown"
	}
}

// Event carries everything an interceptor needs to make a decision or record
// an audit entry. Payload holds the typed MCP object for this phase (for
// example *mcp.CallToolParamsRaw or *mcp.CallToolResult); security
// interceptors may type-switch on it and, for results, replace it in place.
type Event struct {
	Phase           Phase
	Time            time.Time
	Agent           string
	AgentKind       string
	Client          string
	Server          string
	Method          string
	Tool            string
	Internal        bool
	ProtocolVersion string
	SessionID       string
	Duration        time.Duration
	OK              bool
	Err             error
	Payload         any
	// Decision is the security verdict for this event. The security
	// interceptor populates it before the audit interceptor runs.
	Decision security.Decision
	// Authorization is set when a request was refused by capability policy.
	Authorization *AuthorizationDecision
}

// AuthorizationDecision is the audit-safe result of a capability policy
// check. It never contains request content.
type AuthorizationDecision struct {
	Decision string
	Source   string
	Kind     string
	Server   string
	Item     string
}

// Interceptor inspects events. Before must be side-effect free on failure:
// returning an error blocks the request and is surfaced to the agent.
type Interceptor interface {
	Name() string
	// Before runs for PhaseClientRequest.
	Before(ctx context.Context, ev *Event) error
	// After runs for PhaseUpstreamResult, or for PhaseBlocked when Before
	// rejected the request. It must not fail the request.
	After(ctx context.Context, ev *Event)
}

// Chain runs a sequence of interceptors.
type Chain struct {
	items []Interceptor
}

// New builds a chain.
func New(items ...Interceptor) *Chain {
	return &Chain{items: items}
}

// Items returns the configured interceptors.
func (c *Chain) Items() []Interceptor {
	return c.items
}

// Before runs every interceptor's Before hook, stopping at the first error.
func (c *Chain) Before(ctx context.Context, ev *Event) error {
	for _, it := range c.items {
		if err := it.Before(ctx, ev); err != nil {
			return err
		}
	}
	return nil
}

// After runs every interceptor's After hook.
func (c *Chain) After(ctx context.Context, ev *Event) {
	for _, it := range c.items {
		it.After(ctx, ev)
	}
}
