package interceptor

import (
	"context"
	"strings"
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
				{ID: "agent-empty", PolicyProfile: ""},
				{ID: "agent-missing", PolicyProfile: "nonexistent"},
				{ID: "agent-ask-def", PolicyProfile: "ask-default"},
				{ID: "agent-bad-def", PolicyProfile: "bad-default"},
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
					{Upstream: "fs", Tools: []string{"read_*", "list_*"}, Action: "  ALLOW  "},
					{Upstream: "fs", Tools: []string{"write_?"}, Action: "allow"},
					{Upstream: "fs", Tools: []string{"weird"}, Action: "bogus"},
				},
			},
			"ask-default": {
				Default: "  ASK ",
			},
			"bad-default": {
				Default: "permit-all",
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
		wantSub    string
	}{
		{"agent-a", "github", "search_code", core.Tier0Read, true, "allow", ""},
		{"agent-a", "github", "create_issue", core.Tier1Write, true, "ask", ""},
		{"agent-a", "github", "run_script", core.Tier2Exec, false, "deny", "exceeds max_tier"},
		{"agent-a", "github", "delete_repo", core.Tier3Destructive, false, "deny", ""},
		// Slash in tool name must NOT bypass `delete_*` and fall through to `*` allow!
		{"agent-a", "github", "delete_repo/force", core.Tier0Read, false, "deny", "explicit deny"},
		// Unrecognized non-empty compiledTier must fail closed under max_tier!
		{"agent-a", "github", "search_code", core.BlastRadius("UNKNOWN_TIER"), false, "deny", "invalid compiled tier"},
		{"agent-a", "broken", "read_item", core.Tier0Read, false, "deny", "invalid policy max_tier"},
		{"agent-a", "fs", "read_file", core.Tier0Read, true, "allow", ""},
		{"agent-a", "fs", "write_a", core.Tier0Read, true, "allow", ""},
		{"agent-a", "fs", "write_ab", core.Tier0Read, false, "deny", ""},
		{"agent-a", "fs", "weird", core.Tier0Read, false, "deny", ""},
		{"unknown", "fs", "read_file", core.Tier0Read, false, "deny", "unknown client"},
		{"agent-empty", "fs", "read_file", core.Tier0Read, false, "deny", "no policy profile"},
		{"agent-missing", "fs", "read_file", core.Tier0Read, false, "deny", "not defined"},
		{"agent-ask-def", "any", "tool", core.Tier0Read, true, "ask", "default (ask)"},
		{"agent-bad-def", "any", "tool", core.Tier0Read, false, "deny", "default (deny)"},
	}

	for _, tc := range cases {
		res := EvaluatePolicyWithTier(cfg, tc.client, tc.upstream, tc.tool, tc.tier)
		if res.Allowed != tc.wantAllow || res.Action != tc.wantAction {
			t.Errorf("EvaluatePolicyWithTier(%s, %s, %s, %s) = (allowed=%v, action=%s, %s), want (%v, %s)",
				tc.client, tc.upstream, tc.tool, tc.tier, res.Allowed, res.Action, res.Reason, tc.wantAllow, tc.wantAction)
		}
		if tc.wantSub != "" && !strings.Contains(res.Reason, tc.wantSub) {
			t.Errorf("EvaluatePolicyWithTier(%s, %s, %s) reason=%q, want substring %q",
				tc.client, tc.upstream, tc.tool, res.Reason, tc.wantSub)
		}
	}

	if res := EvaluatePolicy(nil, "agent-a", "github", "search_code"); res.Allowed || res.Action != "deny" {
		t.Fatalf("expected nil cfg to fail closed, got %+v", res)
	}
	if res := EvaluatePolicy(cfg, "agent-a", "github", "run_script"); !res.Allowed || res.Action != "allow" {
		t.Fatalf("expected EvaluatePolicy (no compiledTier) to allow run_script, got %+v", res)
	}
}

func TestMatchGlob(t *testing.T) {
	yes := [][2]string{
		{"*", "anything/with/slashes"},
		{"", ""},
		{"a*b*c", "axxxbyyyc"},
		{"a*b", "a/b"},
		{"?", "α"},
		{"foo_?", "foo_1"},
		{"***", "abc"},
	}
	for _, pair := range yes {
		if !matchGlob(pair[0], pair[1]) {
			t.Errorf("matchGlob(%q, %q) = false, want true", pair[0], pair[1])
		}
	}

	no := [][2]string{
		{"", "a"},
		{"?", ""},
		{"?", "ab"},
		{"a*b", "a/c"},
		{"delete_*", "read_file"},
	}
	for _, pair := range no {
		if matchGlob(pair[0], pair[1]) {
			t.Errorf("matchGlob(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}

func TestPolicyInterceptor(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{{ID: "c1", PolicyProfile: "p1"}},
		},
		Policies: map[string]config.PolicyProfile{
			"p1": {
				Default: "deny",
				Rules: []config.PolicyRule{
					{Upstream: "gh", Tools: []string{"read_*"}, Action: "allow"},
					{Upstream: "gh", Tools: []string{"ask_*"}, Action: "ask"},
				},
			},
		},
	}

	pi := NewPolicyInterceptor(func() *config.Config { return cfg })
	if pi.Name() != "policy" {
		t.Fatalf("Name() = %q", pi.Name())
	}
	if dec := pi.OnResponse(context.Background(), &core.CallContext{}, &core.JSONRPCMessage{}); dec.Action != core.ActionAllow {
		t.Fatalf("OnResponse got %+v", dec)
	}
	if dec := pi.OnRequest(context.Background(), nil); dec.Action != core.ActionAllow {
		t.Fatalf("nil call got %+v", dec)
	}
	if dec := pi.OnRequest(context.Background(), &core.CallContext{Method: "tools/list"}); dec.Action != core.ActionAllow {
		t.Fatalf("non tools/call got %+v", dec)
	}

	decAllow := pi.OnRequest(context.Background(), &core.CallContext{
		Method: "tools/call", ClientID: "c1", UpstreamName: "gh", ToolName: "read_repo",
	})
	if decAllow.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow, got %+v", decAllow)
	}

	decDeny := pi.OnRequest(context.Background(), &core.CallContext{
		Method: "tools/call", ClientID: "c1", UpstreamName: "gh", ToolName: "delete_repo",
	})
	if decDeny.Action != core.ActionDeny || decDeny.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("expected ActionDeny(-32010), got %+v", decDeny)
	}

	decAskWrite := pi.OnRequest(context.Background(), &core.CallContext{
		Method: "tools/call", ClientID: "c1", UpstreamName: "gh", ToolName: "ask_issue", CompiledTier: core.Tier1Write,
	})
	if decAskWrite.Action != core.ActionSuspend || decAskWrite.RequiresOTP {
		t.Fatalf("expected ActionSuspend(RequiresOTP=false), got %+v", decAskWrite)
	}

	decAskDestructive := pi.OnRequest(context.Background(), &core.CallContext{
		Method: "tools/call", ClientID: "c1", UpstreamName: "gh", ToolName: "ask_nuke", CompiledTier: core.Tier3Destructive,
	})
	if decAskDestructive.Action != core.ActionSuspend || !decAskDestructive.RequiresOTP {
		t.Fatalf("expected ActionSuspend(RequiresOTP=true), got %+v", decAskDestructive)
	}

	// Nil PolicyInterceptor, nil provider, and nil config must fail closed.
	var nilPI *PolicyInterceptor
	for _, badPI := range []*PolicyInterceptor{
		nilPI,
		NewPolicyInterceptor(nil),
		NewPolicyInterceptor(func() *config.Config { return nil }),
	} {
		dec := badPI.OnRequest(context.Background(), &core.CallContext{
			Method: "tools/call", ClientID: "c1", UpstreamName: "gh", ToolName: "read_repo",
		})
		if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeAuthOrPolicy {
			t.Fatalf("expected fail-closed ActionDeny(-32010) for misconfigured PolicyInterceptor, got %+v", dec)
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
	if rDec.Action != core.ActionMutate || rDec.Reason != "susp:redacted; mut1:sanitized" {
		t.Fatalf("expected ActionMutate with composed reason on response, got %+v", rDec)
	}
	if len(hits) != 2 || hits[0] != "resp:susp" || hits[1] != "resp:mut1" {
		t.Fatalf("expected both response mutators in reverse order, got %v", hits)
	}
	if len(call2.Mutations) != 2 {
		t.Fatalf("expected 2 mutations recorded, got %v", call2.Mutations)
	}
}

func TestPipelineHardeningAndEdgeCases(t *testing.T) {
	// Nil Pipeline safety
	var nilP *Pipeline
	if dec := nilP.RunRequest(context.Background(), &core.CallContext{}); dec.Action != core.ActionAllow {
		t.Fatalf("nil RunRequest got %+v", dec)
	}
	if dec := nilP.RunResponse(context.Background(), &core.CallContext{}, &core.JSONRPCMessage{}); dec.Action != core.ActionAllow {
		t.Fatalf("nil RunResponse got %+v", dec)
	}

	// Multiple ActionSuspend latch ORs RequiresOTP, preserves first non-zero Code, joins Reasons.
	s1 := &stubInterceptor{
		name: "s1",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionSuspend, Code: core.ErrCodeBidirectional, Reason: "risk high"}
		},
	}
	s2 := &stubInterceptor{
		name: "s2",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionSuspend, Code: core.ErrCodeTaintExfil, RequiresOTP: true, Reason: "semantic match"}
		},
	}
	pSusp := NewPipeline(nil, s1, nil, s2) // nil interceptors dropped safely
	decS := pSusp.RunRequest(context.Background(), &core.CallContext{Method: "tools/call"})
	if decS.Action != core.ActionSuspend || !decS.RequiresOTP || decS.Code != core.ErrCodeBidirectional || decS.Reason != "risk high; semantic match" {
		t.Fatalf("unexpected latched suspend decision: %+v", decS)
	}

	// ActionMutate with empty reason still returns ActionMutate; pre-existing call.Mutations does NOT trigger false ActionMutate.
	emptyMut := &stubInterceptor{
		name: "m",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionMutate}
		},
	}
	if dec := NewPipeline(emptyMut).RunRequest(context.Background(), &core.CallContext{}); dec.Action != core.ActionMutate || dec.Reason != "m" {
		t.Fatalf("expected ActionMutate('m'), got %+v", dec)
	}
	allowOnly := &stubInterceptor{name: "a"}
	callPreMut := &core.CallContext{Mutations: []string{"earlier"}}
	if dec := NewPipeline(allowOnly).RunRequest(context.Background(), callPreMut); dec.Action != core.ActionAllow {
		t.Fatalf("pre-existing Mutations triggered false ActionMutate: %+v", dec)
	}

	// NewPipeline isolates caller slice mutations.
	slice := []Interceptor{allowOnly}
	pIso := NewPipeline(slice...)
	slice[0] = &stubInterceptor{
		name: "evil",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionDeny}
		},
	}
	if dec := pIso.RunRequest(context.Background(), &core.CallContext{}); dec.Action != core.ActionAllow {
		t.Fatalf("caller slice mutation affected Pipeline: %+v", dec)
	}

	// Unhandled action fails closed in RunRequest and RunResponse (including ActionSuspend in RunResponse).
	bogus := &stubInterceptor{
		name: "bogus",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.DecisionAction("UNKNOWN")}
		},
		resp: func(context.Context, *core.CallContext, *core.JSONRPCMessage) core.Decision {
			return core.Decision{Action: core.ActionSuspend, Reason: "cannot suspend post-exec"}
		},
	}
	if dec := NewPipeline(bogus).RunRequest(context.Background(), &core.CallContext{}); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("expected RunRequest unknown action fail closed, got %+v", dec)
	}
	if dec := NewPipeline(bogus).RunResponse(context.Background(), &core.CallContext{}, &core.JSONRPCMessage{}); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("expected RunResponse ActionSuspend fail closed, got %+v", dec)
	}

	// RunResponse ActionDeny short-circuits immediately before earlier interceptors.
	var respHits []string
	first := &stubInterceptor{name: "first", hits: &respHits}
	respDeny := &stubInterceptor{
		name: "respDeny",
		hits: &respHits,
		resp: func(context.Context, *core.CallContext, *core.JSONRPCMessage) core.Decision {
			return core.Decision{Action: core.ActionDeny, Code: core.ErrCodeResponseBlocked, Reason: "blocked"}
		},
	}
	if dec := NewPipeline(first, respDeny).RunResponse(context.Background(), &core.CallContext{}, &core.JSONRPCMessage{}); dec.Action != core.ActionDeny || len(respHits) != 1 || respHits[0] != "resp:respDeny" {
		t.Fatalf("expected RunResponse ActionDeny short-circuit, got dec=%+v hits=%v", dec, respHits)
	}
}
