package interceptor

import (
	"context"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// === Policy Engine Tests =====================================================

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
					{Upstream: "  ", Tools: []string{"*"}, Action: "allow"},
					{Upstream: "fs", Tools: []string{"", "  "}, Action: "allow"},
					{Upstream: "github", Tools: []string{"delete_*"}, Action: "deny"},
					{Upstream: "github", Tools: []string{"create_*"}, Action: "ask"},
					{
						Upstream: "github",
						Tools:    []string{"*"},
						Action:   "allow",
						MaxTier:  "TIER_1_WRITE",
					},
					{
						Upstream: "broken",
						Tools:    []string{"*"},
						Action:   "allow",
						MaxTier:  "readonly",
					},
					{
						Upstream: " fs ",
						Tools:    []string{" read_* ", "list_*"},
						Action:   "  ALLOW  ",
					},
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
		{
			"agent-a", "github", "run_script", core.Tier2Exec,
			false, "deny", "exceeds max_tier",
		},
		{"agent-a", "github", "run_script", core.BlastRadius("1"), true, "allow", ""},
		{
			"agent-a", "github", "run_script", core.BlastRadius("2"),
			false, "deny", "exceeds max_tier",
		},
		{"agent-a", "github", "delete_repo", core.Tier3Destructive, false, "deny", ""},
		// Slash in tool name must NOT bypass `delete_*` to fall through to `*`.
		{
			"agent-a", "github", "delete_repo/force", core.Tier0Read,
			false, "deny", "explicit deny",
		},
		// Unrecognized non-empty compiledTier must fail closed under max_tier.
		{
			"agent-a", "github", "search_code", core.BlastRadius("UNKNOWN_TIER"),
			false, "deny", "invalid compiled tier",
		},
		{
			"agent-a", "broken", "read_item", core.Tier0Read,
			false, "deny", "invalid policy max_tier",
		},
		{"agent-a", "fs", "read_file", core.Tier0Read, true, "allow", ""},
		{"agent-a", "fs", "write_a", core.Tier0Read, true, "allow", ""},
		{"agent-a", "fs", "write_ab", core.Tier0Read, false, "deny", ""},
		{
			"agent-a", "fs", "weird", core.Tier0Read,
			false, "deny", "unrecognized policy rule action",
		},
		{"unknown", "fs", "read_file", core.Tier0Read, false, "deny", "unknown client"},
		{
			"agent-empty", "fs", "read_file", core.Tier0Read,
			false, "deny", "no policy profile",
		},
		{
			"agent-missing", "fs", "read_file", core.Tier0Read,
			false, "deny", "not defined",
		},
		{"agent-ask-def", "any", "tool", core.Tier0Read, true, "ask", "default (ask)"},
		{"agent-bad-def", "any", "tool", core.Tier0Read, false, "deny", "default (deny)"},
		{"   ", "fs", "read_file", core.Tier0Read, false, "deny", "client ID is empty"},
		{"agent-a", " ", "read_file", core.Tier0Read, false, "deny", "upstream name is empty"},
		{"agent-a", "fs", "\t", core.Tier0Read, false, "deny", "tool name is empty"},
	}

	for _, tc := range cases {
		res := EvaluatePolicyWithTier(cfg, tc.client, tc.upstream, tc.tool, tc.tier)
		if res.Allowed != tc.wantAllow || res.Action != tc.wantAction {
			t.Errorf(
				"EvaluatePolicyWithTier(%q, %q, %q, %q) = "+
					"(allowed=%v, action=%s, %s), want (%v, %s)",
				tc.client, tc.upstream, tc.tool, tc.tier,
				res.Allowed, res.Action, res.Reason, tc.wantAllow, tc.wantAction,
			)
		}
		if tc.wantSub != "" && !strings.Contains(res.Reason, tc.wantSub) {
			t.Errorf(
				"EvaluatePolicyWithTier(%q, %q, %q) reason=%q, want %q",
				tc.client, tc.upstream, tc.tool, res.Reason, tc.wantSub,
			)
		}
	}

	if res := EvaluatePolicy(nil, "agent-a", "github", "search_code"); res.Allowed ||
		res.Action != "deny" {
		t.Fatalf("expected nil cfg to fail closed, got %+v", res)
	}
	// EvaluatePolicy (dry-run, empty compiledTier) skips max_tier comparison.
	if res := EvaluatePolicy(cfg, "agent-a", "github", "run_script"); !res.Allowed ||
		res.Action != "allow" {
		t.Fatalf("expected dry-run EvaluatePolicy to allow run_script, got %+v", res)
	}
	// EvaluatePolicyWithTier with empty compiledTier (e.g. no ToolGuard) also
	// skips max_tier so tools/list discovery remains functional without guard.
	if res := EvaluatePolicyWithTier(
		cfg, "agent-a", "github", "run_script", "",
	); !res.Allowed || res.Action != "allow" {
		t.Fatalf("expected EvaluatePolicyWithTier empty tier allow, got %+v", res)
	}
}

func TestMatchGlob(t *testing.T) {
	yes := [][2]string{
		{"*", "anything/with/slashes"},
		{"", ""},
		{"a*b*c", "axxxbyyyc"},
		{"a*b", "a/b"},
		{"a*b", "abxb"},
		{"?", "α"},
		{"α?γ*", "αβγδε"},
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
		{"a*b*c", "axxxbyyy"},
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
					{
						Upstream: "gh",
						Tools:    []string{"capped_*"},
						Action:   "allow",
						MaxTier:  "TIER_1_WRITE",
					},
					{Upstream: "gh", Tools: []string{"ask_*"}, Action: "ask"},
				},
			},
		},
	}

	pi := NewPolicyInterceptor(func() *config.Config { return cfg })
	if pi.Name() != "policy" {
		t.Fatalf("Name() = %q", pi.Name())
	}
	if dec := pi.OnResponse(
		context.Background(),
		&core.CallContext{},
		&core.JSONRPCMessage{},
	); dec.Action != core.ActionAllow {
		t.Fatalf("OnResponse got %+v", dec)
	}
	if dec := pi.OnRequest(context.Background(), nil); dec.Action != core.ActionAllow {
		t.Fatalf("nil call got %+v", dec)
	}
	if dec := pi.OnRequest(
		context.Background(),
		&core.CallContext{Method: "tools/list"},
	); dec.Action != core.ActionAllow {
		t.Fatalf("non tools/call got %+v", dec)
	}

	// Non-max_tier allow rule allows calls even when CompiledTier is empty.
	decAllow := pi.OnRequest(context.Background(), &core.CallContext{
		Method:       "tools/call",
		ClientID:     "c1",
		UpstreamName: "gh",
		ToolName:     "read_repo",
	})
	if decAllow.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow, got %+v", decAllow)
	}

	// Runtime max_tier rule fails closed when CompiledTier is missing.
	decMissingTier := pi.OnRequest(context.Background(), &core.CallContext{
		Method:       "tools/call",
		ClientID:     "c1",
		UpstreamName: "gh",
		ToolName:     "capped_edit",
	})
	if decMissingTier.Action != core.ActionDeny ||
		decMissingTier.Code != core.ErrCodeAuthOrPolicy ||
		!strings.Contains(decMissingTier.Reason, "missing compiled tier") {
		t.Fatalf("expected fail-closed missing tier deny, got %+v", decMissingTier)
	}
	decCappedOK := pi.OnRequest(context.Background(), &core.CallContext{
		Method:       "tools/call",
		ClientID:     "c1",
		UpstreamName: "gh",
		ToolName:     "capped_edit",
		CompiledTier: core.Tier1Write,
	})
	if decCappedOK.Action != core.ActionAllow {
		t.Fatalf("expected ActionAllow within max_tier, got %+v", decCappedOK)
	}

	decDeny := pi.OnRequest(context.Background(), &core.CallContext{
		Method:       "tools/call",
		ClientID:     "c1",
		UpstreamName: "gh",
		ToolName:     "delete_repo",
	})
	if decDeny.Action != core.ActionDeny || decDeny.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("expected ActionDeny(-32001), got %+v", decDeny)
	}

	decAskWrite := pi.OnRequest(context.Background(), &core.CallContext{
		Method:       "tools/call",
		ClientID:     "c1",
		UpstreamName: "gh",
		ToolName:     "ask_issue",
		CompiledTier: core.Tier1Write,
	})
	if decAskWrite.Action != core.ActionSuspend || decAskWrite.RequiresOTP {
		t.Fatalf("expected ActionSuspend(RequiresOTP=false), got %+v", decAskWrite)
	}

	for _, tier := range []core.BlastRadius{
		core.Tier3Destructive,
		core.BlastRadius("3"),
	} {
		decAskDestructive := pi.OnRequest(context.Background(), &core.CallContext{
			Method:       "tools/call",
			ClientID:     "c1",
			UpstreamName: "gh",
			ToolName:     "ask_nuke",
			CompiledTier: tier,
		})
		if decAskDestructive.Action != core.ActionSuspend ||
			!decAskDestructive.RequiresOTP {
			t.Fatalf("tier %q: expected ActionSuspend(RequiresOTP=true), got %+v",
				tier, decAskDestructive)
		}
	}

	// Nil PolicyInterceptor, nil provider, and nil config must fail closed.
	var nilPI *PolicyInterceptor
	for _, badPI := range []*PolicyInterceptor{
		nilPI,
		NewPolicyInterceptor(nil),
		NewPolicyInterceptor(func() *config.Config { return nil }),
	} {
		dec := badPI.OnRequest(context.Background(), &core.CallContext{
			Method:       "tools/call",
			ClientID:     "c1",
			UpstreamName: "gh",
			ToolName:     "read_repo",
		})
		if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeAuthOrPolicy {
			t.Fatalf("expected fail-closed ActionDeny(-32001), got %+v", dec)
		}
	}
}
