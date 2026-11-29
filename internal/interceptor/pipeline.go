package interceptor

import (
	"context"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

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
	OnResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision
}

// ConfigProvider returns the latest hot-reloaded proxy configuration.
//
// Supplied by `internal/daemon` (`daemon.New`) and consumed by
// [NewPolicyInterceptor], `internal/ingress`, `internal/multiplexer`, and
// pipeline stages so `SIGHUP` / `outpost reload` updates take effect live.
type ConfigProvider func() *config.Config

// Pipeline orchestrates an ordered slice of [Interceptor] stages in forward
// order on requests ([Pipeline.RunRequest]) and reverse onion order on
// responses ([Pipeline.RunResponse]).
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewPipeline] and
// invoked by `internal/multiplexer` on every MCP request and response.
type Pipeline struct {
	interceptors []Interceptor
}

// NewPipeline constructs a [Pipeline] executing interceptors in the provided
// order on [Pipeline.RunRequest] and in reverse order on [Pipeline.RunResponse].
//
// Called by `internal/daemon.New` and unit tests across `discovery`, `ingress`,
// and `multiplexer`.
func NewPipeline(interceptors ...Interceptor) *Pipeline {
	return &Pipeline{interceptors: interceptors}
}

// RunRequest executes all registered request interceptors in forward order with
// strict precedence: [core.ActionDeny] short-circuits immediately;
// [core.ActionMutate] records mutations on call and continues;
// [core.ActionSuspend] latches (OR-ing `RequiresOTP` and collecting reasons)
// while remaining deterministic validators run so a later [core.ActionDeny]
// always overrides an interactive prompt.
//
// Called by `internal/multiplexer` prior to upstream tool execution.
func (p *Pipeline) RunRequest(ctx context.Context, call *core.CallContext) core.Decision {
	var (
		hasSuspend  bool
		suspendDec  core.Decision
		suspendMsgs []string
	)

	for _, ic := range p.interceptors {
		dec := ic.OnRequest(ctx, call)
		switch dec.Action {
		case "", core.ActionAllow:
			continue
		case core.ActionDeny:
			return dec
		case core.ActionMutate:
			if call != nil && dec.Reason != "" {
				call.Mutations = append(call.Mutations, ic.Name()+":"+dec.Reason)
			}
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
		}
	}

	if hasSuspend {
		suspendDec.Action = core.ActionSuspend
		suspendDec.Reason = strings.Join(suspendMsgs, "; ")
		return suspendDec
	}
	if call != nil && len(call.Mutations) > 0 {
		return core.Decision{Action: core.ActionMutate, Reason: strings.Join(call.Mutations, "; ")}
	}
	return core.Decision{Action: core.ActionAllow}
}

// RunResponse executes response interceptors in reverse registration order
// (onion model). [core.ActionDeny] short-circuits immediately;
// [core.ActionMutate] composes across all mutators (such as Unicode/ANSI
// sanitization followed by Vault DLP redaction).
//
// Called by `internal/multiplexer` after an upstream returns a response.
func (p *Pipeline) RunResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	var mutated bool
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
			if call != nil && dec.Reason != "" {
				call.Mutations = append(call.Mutations, ic.Name()+":"+dec.Reason)
			}
		}
	}
	if mutated {
		return core.Decision{Action: core.ActionMutate}
	}
	return core.Decision{Action: core.ActionAllow}
}

// PolicyInterceptor enforces per-client tool authorization rules and `max_tier`
// limits on `tools/call` requests via [EvaluatePolicyWithTier].
//
// Constructed via [NewPolicyInterceptor] and placed second in [Pipeline] by
// `internal/daemon` (after rate limiting and before argument inspection).
type PolicyInterceptor struct {
	getConfig ConfigProvider
}

// NewPolicyInterceptor returns a [PolicyInterceptor] that reads live policy
// profiles and client mappings from getConfig on each request.
//
// Called by `internal/daemon.New` and multiplexer/ingress tests.
func NewPolicyInterceptor(getConfig ConfigProvider) *PolicyInterceptor {
	return &PolicyInterceptor{getConfig: getConfig}
}

// Name returns `"policy"`, the interceptor stage identifier.
func (p *PolicyInterceptor) Name() string {
	return "policy"
}

// OnRequest authorizes `tools/call` requests against the calling client's
// [config.PolicyProfile] and compiled [core.BlastRadius], returning
// [core.ActionDeny] ([core.ErrCodeAuthOrPolicy]) on denied calls,
// [core.ActionSuspend] (`RequiresOTP` true for [core.Tier3Destructive]) on
// `"ask"` rules, or [core.ActionAllow] on allowed calls and non-`tools/call`
// methods.
func (p *PolicyInterceptor) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}

	cfg := p.getConfig()
	res := EvaluatePolicyWithTier(cfg, call.ClientID, call.UpstreamName, call.ToolName, call.CompiledTier)
	if !res.Allowed {
		return core.Decision{
			Action: core.ActionDeny,
			Reason: res.Reason,
			Code:   core.ErrCodeAuthOrPolicy,
		}
	}
	if res.Action == "ask" {
		return core.Decision{
			Action:      core.ActionSuspend,
			Reason:      res.Reason,
			RequiresOTP: call.CompiledTier == core.Tier3Destructive,
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

// OnResponse is a no-op for [PolicyInterceptor] and always returns
// [core.ActionAllow].
func (p *PolicyInterceptor) OnResponse(_ context.Context, _ *core.CallContext, _ *core.JSONRPCMessage) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}
