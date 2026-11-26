package interceptor

import (
	"context"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

type stubInterceptor struct {
	name string
	req  func(ctx context.Context, call *core.CallContext) core.Decision
	resp func(ctx context.Context, call *core.CallContext, msg *core.JSONRPCMessage) core.Decision
	hits *[]string
}

func (s *stubInterceptor) Name() string { return s.name }
func (s *stubInterceptor) OnRequest(ctx context.Context, call *core.CallContext) core.Decision {
	if s.hits != nil {
		*s.hits = append(*s.hits, "req:"+s.name)
	}
	if s.req != nil {
		return s.req(ctx, call)
	}
	return core.Decision{Action: core.ActionAllow}
}
func (s *stubInterceptor) OnResponse(ctx context.Context, call *core.CallContext, msg *core.JSONRPCMessage) core.Decision {
	if s.hits != nil {
		*s.hits = append(*s.hits, "resp:"+s.name)
	}
	if s.resp != nil {
		return s.resp(ctx, call, msg)
	}
	return core.Decision{Action: core.ActionAllow}
}

func TestEvaluatePolicy(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{
				{ID: "agent-a", PolicyProfile: "restricted"},
			},
		},
		Policies: map[string]config.PolicyProfile{
			"restricted": {
				Default: "deny",
				Rules: []config.PolicyRule{
					{Upstream: "github", Tools: []string{"delete_*"}, Action: "deny"},
					{Upstream: "github", Tools: []string{"create_*"}, Action: "ask"},
					{Upstream: "github", Tools: []string{"*"}, Action: "allow", MaxTier: "TIER_1_WRITE"},
					{Upstream: "broken", Tools: []string{"*"}, Action: "allow", MaxTier: "readonly"},
					{Upstream: "fs", Tools: []string{"read_*", "list_*"}, Action: "allow"},
				},
			},
		},
	}

	cases := []struct {
		client     string
		upstream   string
		tool       string
		tier       core.BlastRadius
		wantAllow  bool
		wantAction string
	}{
		{"agent-a", "github", "search_code", core.Tier0Read, true, "allow"},
		{"agent-a", "github", "create_issue", core.Tier1Write, true, "ask"},
		{"agent-a", "github", "run_script", core.Tier2Exec, false, "deny"}, // exceeds max_tier
		{"agent-a", "github", "delete_repo", core.Tier3Destructive, false, "deny"},
		{"agent-a", "broken", "read_item", core.Tier0Read, false, "deny"}, // invalid max_tier fails closed
		{"agent-a", "fs", "read_file", core.Tier0Read, true, "allow"},
		{"agent-a", "fs", "write_file", core.Tier1Write, false, "deny"},
		{"unknown", "fs", "read_file", core.Tier0Read, false, "deny"},
	}

	for _, tc := range cases {
		res := EvaluatePolicyWithTier(cfg, tc.client, tc.upstream, tc.tool, tc.tier)
		if res.Allowed != tc.wantAllow || res.Action != tc.wantAction {
			t.Errorf("EvaluatePolicyWithTier(%s, %s, %s, %s) = (allowed=%v, action=%s, %s), want (%v, %s)",
				tc.client, tc.upstream, tc.tool, tc.tier, res.Allowed, res.Action, res.Reason, tc.wantAllow, tc.wantAction)
		}
	}
}

func TestPipelinePrecedenceAndMutationComposition(t *testing.T) {
	var hits []string
	mut1 := &stubInterceptor{
		name: "mut1",
		hits: &hits,
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "trimmed"}
		},
		resp: func(context.Context, *core.CallContext, *core.JSONRPCMessage) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "sanitized"}
		},
	}
	susp := &stubInterceptor{
		name: "susp",
		hits: &hits,
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionSuspend, Reason: "ask human"}
		},
		resp: func(context.Context, *core.CallContext, *core.JSONRPCMessage) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "redacted"}
		},
	}
	deny := &stubInterceptor{
		name: "deny",
		hits: &hits,
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionDeny, Code: core.ErrCodeArgInspection, Reason: "bad path"}
		},
	}

	// Verify ActionDeny overrides ActionSuspend and ActionMutate continues
	p := NewPipeline(mut1, susp, deny)
	call := &core.CallContext{Method: "tools/call"}
	dec := p.RunRequest(context.Background(), call)
	if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeArgInspection {
		t.Fatalf("expected ActionDeny(-32011), got %+v", dec)
	}
	if len(call.Mutations) != 1 || call.Mutations[0] != "mut1:trimmed" {
		t.Fatalf("expected mut1 recorded before deny, got %v", call.Mutations)
	}

	// Verify ActionMutate composes through all response stages without short-circuiting
	hits = nil
	call2 := &core.CallContext{Method: "tools/call"}
	p2 := NewPipeline(mut1, susp)
	rDec := p2.RunResponse(context.Background(), call2, &core.JSONRPCMessage{JSONRPC: "2.0"})
	if rDec.Action != core.ActionMutate {
		t.Fatalf("expected ActionMutate on response, got %+v", rDec)
	}
	if len(hits) != 2 || hits[0] != "resp:susp" || hits[1] != "resp:mut1" {
		t.Fatalf("expected both response mutators in reverse order, got %v", hits)
	}
	if len(call2.Mutations) != 2 {
		t.Fatalf("expected 2 mutations recorded, got %v", call2.Mutations)
	}
}
