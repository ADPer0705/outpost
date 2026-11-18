package interceptor

import (
	"context"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// Interceptor defines a pluggable pre-execution and post-execution hook.
// v1 uses PolicyInterceptor; v2+ can register HITL, rate-limiting, or DLP interceptors here.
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

func (p *Pipeline) RunRequest(ctx context.Context, call *core.CallContext) core.Decision {
	for _, ic := range p.interceptors {
		dec := ic.OnRequest(ctx, call)
		if dec.Action != "" && dec.Action != core.ActionAllow {
			return dec
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

func (p *Pipeline) RunResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	// Reverse order (onion model) for response inspection
	for i := len(p.interceptors) - 1; i >= 0; i-- {
		dec := p.interceptors[i].OnResponse(ctx, call, resp)
		if dec.Action != "" && dec.Action != core.ActionAllow {
			return dec
		}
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
	res := EvaluatePolicy(cfg, call.ClientID, call.UpstreamName, call.ToolName)
	if !res.Allowed {
		return core.Decision{
			Action: core.ActionDeny,
			Reason: res.Reason,
			Code:   -32001,
		}
	}
	return core.Decision{Action: core.ActionAllow}
}

func (p *PolicyInterceptor) OnResponse(_ context.Context, _ *core.CallContext, _ *core.JSONRPCMessage) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}
