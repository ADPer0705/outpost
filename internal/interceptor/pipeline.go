package interceptor

import (
	"context"
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// === Contracts ===============================================================

// Interceptor defines a pluggable pre-execution and post-execution security
// stage evaluated by [Pipeline].
//
// Structurally implemented across the codebase by `ratelimit.Limiter`,
// [PolicyInterceptor], `inspector.ArgInspector`, `taint.Store`,
// `session.Manager`, `dlp.Redactor`, and `sanitizer.Interceptor`.
type Interceptor interface {
	// Name returns the stable stage identifier (e.g., `"policy"`, `"dlp"`,
	// `"taint"`) recorded in `call.Mutations` and diagnostics.
	Name() string
	// OnRequest inspects or mutates an inbound call before upstream execution.
	OnRequest(ctx context.Context, call *core.CallContext) core.Decision
	// OnResponse inspects or mutates an outbound upstream response in reverse
	// pipeline order.
	OnResponse(
		ctx context.Context,
		call *core.CallContext,
		resp *core.JSONRPCMessage,
	) core.Decision
}

// RequestCommitter is an optional interface implemented by interceptors that
// defer stateful request mutations until all request checks and any HITL
// approval succeed.
type RequestCommitter interface {
	CommitRequest(call *core.CallContext)
}

// ConfigProvider returns the latest hot-reloaded proxy configuration.
//
// Supplied by `internal/daemon` (`daemon.New`) and consumed by
// [NewPolicyInterceptor], `internal/ingress`, `internal/multiplexer`, and
// pipeline stages so `SIGHUP` / `outpost reload` updates take effect live.
type ConfigProvider func() *config.Config

// === Pipeline ================================================================

// Pipeline orchestrates an ordered slice of [Interceptor] stages in forward
// order on requests ([Pipeline.RunRequest]) and reverse onion order on
// responses ([Pipeline.RunResponse]).
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewPipeline] and
// invoked by `internal/multiplexer` on every MCP request and response. Safe
// for nil-receiver calls.
type Pipeline struct {
	interceptors []Interceptor
}

// NewPipeline constructs a [Pipeline] executing interceptors in the provided
// order on [Pipeline.RunRequest] and in reverse order on
// [Pipeline.RunResponse], filtering out any nil entries and isolating the
// internal slice from caller mutations.
//
// Called by `internal/daemon.New` and unit tests across `discovery`, `ingress`,
// and `multiplexer`.
func NewPipeline(interceptors ...Interceptor) *Pipeline {
	copied := make([]Interceptor, 0, len(interceptors))
	for _, ic := range interceptors {
		if ic != nil {
			copied = append(copied, ic)
		}
	}
	return &Pipeline{interceptors: copied}
}

// RunRequest executes all registered request interceptors in forward order with
// strict precedence: [core.ActionDeny] (and any unhandled action, failing
// closed) short-circuits immediately; [core.ActionMutate] records stage
// mutations and continues; [core.ActionSuspend] latches (OR-ing `RequiresOTP`,
// preserving the first non-zero `Code`, and joining reasons) while remaining
// deterministic validators run so a later [core.ActionDeny] always overrides an
// interactive prompt.
//
// Called by `internal/multiplexer` prior to upstream tool execution. Returns
// [core.ActionAllow] on a nil receiver.
func (p *Pipeline) RunRequest(ctx context.Context, call *core.CallContext) core.Decision {
	if p == nil {
		return core.Decision{Action: core.ActionAllow}
	}
	var (
		hasSuspend  bool
		suspendDec  core.Decision
		suspendMsgs []string
		mutated     bool
		mutatedMsgs []string
	)

	for _, ic := range p.interceptors {
		dec := ic.OnRequest(ctx, call)
		switch dec.Action {
		case "", core.ActionAllow:
			continue
		case core.ActionDeny:
			return dec
		case core.ActionMutate:
			mutated = true
			entry := formatMutation(ic, dec.Reason)
			if call != nil {
				call.Mutations = append(call.Mutations, entry)
			}
			mutatedMsgs = append(mutatedMsgs, entry)
		case core.ActionSuspend:
			hasSuspend = true
			if dec.RequiresOTP {
				suspendDec.RequiresOTP = true
			}
			if dec.Code != 0 && suspendDec.Code == 0 {
				suspendDec.Code = dec.Code
			}
			if dec.Reason != "" {
				suspendMsgs = append(suspendMsgs, dec.Reason)
			}
		default:
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeAuthOrPolicy,
				Reason: fmt.Sprintf(
					"unhandled interceptor action %q from %s",
					dec.Action,
					stageName(ic),
				),
			}
		}
	}

	if hasSuspend {
		suspendDec.Action = core.ActionSuspend
		suspendDec.Reason = strings.Join(suspendMsgs, "; ")
		return suspendDec
	}
	if mutated {
		return core.Decision{
			Action: core.ActionMutate,
			Reason: strings.Join(mutatedMsgs, "; "),
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

// CommitRequest notifies interceptors implementing [RequestCommitter] that the
// inbound call passed all request validators and any HITL approval and is ready
// to execute upstream. Safe on nil receivers.
func (p *Pipeline) CommitRequest(call *core.CallContext) {
	if p == nil || call == nil {
		return
	}
	for _, ic := range p.interceptors {
		if committer, ok := ic.(RequestCommitter); ok {
			committer.CommitRequest(call)
		}
	}
}

// RunResponse executes response interceptors in reverse registration order
// (onion model). [core.ActionDeny] (and any unhandled post-execution action
// such as [core.ActionSuspend], failing closed) short-circuits immediately;
// [core.ActionMutate] composes across all mutators (such as Unicode/ANSI
// sanitization followed by Vault DLP redaction) and propagates joined mutation
// reasons.
//
// Called by `internal/multiplexer` after an upstream returns a response.
// Returns [core.ActionAllow] on a nil receiver.
func (p *Pipeline) RunResponse(
	ctx context.Context,
	call *core.CallContext,
	resp *core.JSONRPCMessage,
) core.Decision {
	if p == nil {
		return core.Decision{Action: core.ActionAllow}
	}
	var (
		mutated     bool
		mutatedMsgs []string
	)
	for i := len(p.interceptors) - 1; i >= 0; i-- {
		ic := p.interceptors[i]
		dec := ic.OnResponse(ctx, call, resp)
		switch dec.Action {
		case "", core.ActionAllow:
			continue
		case core.ActionDeny:
			return dec
		case core.ActionMutate:
			mutated = true
			entry := formatMutation(ic, dec.Reason)
			if call != nil {
				call.Mutations = append(call.Mutations, entry)
			}
			mutatedMsgs = append(mutatedMsgs, entry)
		default:
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeAuthOrPolicy,
				Reason: fmt.Sprintf(
					"unhandled response interceptor action %q from %s",
					dec.Action,
					stageName(ic),
				),
			}
		}
	}
	if mutated {
		return core.Decision{
			Action: core.ActionMutate,
			Reason: strings.Join(mutatedMsgs, "; "),
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

// === Helpers =================================================================

// stageName returns ic.Name() trimmed of whitespace, falling back to "unknown"
// when ic is nil or has an empty name.
func stageName(ic Interceptor) string {
	if ic == nil {
		return "unknown"
	}
	if name := strings.TrimSpace(ic.Name()); name != "" {
		return name
	}
	return "unknown"
}

// formatMutation builds the "<stage>" or "<stage>:<reason>" mutation log entry
// recorded on [core.CallContext.Mutations] and joined into decision reasons.
func formatMutation(ic Interceptor, reason string) string {
	entry := stageName(ic)
	if reason != "" {
		entry += ":" + reason
	}
	return entry
}
