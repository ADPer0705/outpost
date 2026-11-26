package interceptor

import (
	"context"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// Interceptor defines a pluggable pre-execution and post-execution hook.
type Interceptor interface {
	Name() string
	OnRequest(ctx context.Context, call *core.CallContext) core.Decision
	OnResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision
}

// ConfigProvider allows interceptors to read the latest hot-reloaded configuration.
type ConfigProvider func() *config.Config

type Pipeline struct {
	interceptors []Interceptor
}

func NewPipeline(interceptors ...Interceptor) *Pipeline {
	return &Pipeline{interceptors: interceptors}
}

// RunRequest executes all request interceptors with strict precedence:
// ActionDeny short-circuits immediately; ActionMutate records mutations and
// continues; ActionSuspend latches while remaining deterministic validators run
// so a later ActionDeny always overrides an interactive prompt.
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

// RunResponse executes response interceptors in reverse order (onion model).
// ActionDeny short-circuits immediately; ActionMutate composes across all
// mutators (e.g., Unicode/ANSI sanitization followed by Vault DLP redaction).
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

// PolicyInterceptor enforces per-client tool access rules on tools/call.
type PolicyInterceptor struct {
	getConfig ConfigProvider
}

func NewPolicyInterceptor(getConfig ConfigProvider) *PolicyInterceptor {
	return &PolicyInterceptor{getConfig: getConfig}
}

func (p *PolicyInterceptor) Name() string {
	return "policy"
}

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

func (p *PolicyInterceptor) OnResponse(_ context.Context, _ *core.CallContext, _ *core.JSONRPCMessage) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}
