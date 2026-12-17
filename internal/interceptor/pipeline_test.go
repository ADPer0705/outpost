package interceptor

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/core"
)

// === Test Stubs ==============================================================

type stubInterceptor struct {
	name string
	req  func(ctx context.Context, call *core.CallContext) core.Decision
	resp func(
		ctx context.Context,
		call *core.CallContext,
		msg *core.JSONRPCMessage,
	) core.Decision
	hits *[]string
}

func (s *stubInterceptor) Name() string { return s.name }

func (s *stubInterceptor) OnRequest(
	ctx context.Context,
	call *core.CallContext,
) core.Decision {
	if s.hits != nil {
		*s.hits = append(*s.hits, "req:"+s.name)
	}
	if s.req != nil {
		return s.req(ctx, call)
	}
	return core.Decision{Action: core.ActionAllow}
}

func (s *stubInterceptor) OnResponse(
	ctx context.Context,
	call *core.CallContext,
	msg *core.JSONRPCMessage,
) core.Decision {
	if s.hits != nil {
		*s.hits = append(*s.hits, "resp:"+s.name)
	}
	if s.resp != nil {
		return s.resp(ctx, call, msg)
	}
	return core.Decision{Action: core.ActionAllow}
}

type stubCommitter struct {
	stubInterceptor
}

func (s *stubCommitter) CommitRequest(_ *core.CallContext) {
	if s.hits != nil {
		*s.hits = append(*s.hits, "commit:"+s.name)
	}
}

// === Pipeline Tests ==========================================================

func TestPipelinePrecedenceAndMutationComposition(t *testing.T) {
	var hits []string
	mut1 := &stubInterceptor{
		name: "mut1",
		hits: &hits,
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "trimmed"}
		},
		resp: func(
			context.Context,
			*core.CallContext,
			*core.JSONRPCMessage,
		) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "sanitized"}
		},
	}
	susp := &stubInterceptor{
		name: "susp",
		hits: &hits,
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionSuspend, Reason: "ask human"}
		},
		resp: func(
			context.Context,
			*core.CallContext,
			*core.JSONRPCMessage,
		) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "redacted"}
		},
	}
	deny := &stubInterceptor{
		name: "deny",
		hits: &hits,
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeArgInspection,
				Reason: "bad path",
			}
		},
	}

	// ActionDeny overrides ActionSuspend while earlier mutations are kept.
	p := NewPipeline(mut1, susp, deny)
	call := &core.CallContext{Method: "tools/call"}
	dec := p.RunRequest(context.Background(), call)
	if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeArgInspection {
		t.Fatalf("expected ActionDeny(-32011), got %+v", dec)
	}
	if len(call.Mutations) != 1 || call.Mutations[0] != "mut1:trimmed" {
		t.Fatalf("expected mut1 recorded before deny, got %v", call.Mutations)
	}

	// ActionMutate + ActionSuspend returns suspend while keeping the mutation.
	callMutSusp := &core.CallContext{Method: "tools/call"}
	decMS := NewPipeline(mut1, susp).RunRequest(context.Background(), callMutSusp)
	if decMS.Action != core.ActionSuspend || decMS.Reason != "ask human" {
		t.Fatalf("expected ActionSuspend('ask human'), got %+v", decMS)
	}
	if !slices.Equal(callMutSusp.Mutations, []string{"mut1:trimmed"}) {
		t.Fatalf("expected mutation kept with suspend, got %v", callMutSusp.Mutations)
	}

	// ActionMutate composes across response stages without short-circuiting.
	hits = nil
	call2 := &core.CallContext{Method: "tools/call"}
	p2 := NewPipeline(mut1, susp)
	rDec := p2.RunResponse(
		context.Background(),
		call2,
		&core.JSONRPCMessage{JSONRPC: "2.0"},
	)
	if rDec.Action != core.ActionMutate ||
		rDec.Reason != "susp:redacted; mut1:sanitized" {
		t.Fatalf("expected ActionMutate with composed reason, got %+v", rDec)
	}
	if !slices.Equal(hits, []string{"resp:susp", "resp:mut1"}) {
		t.Fatalf("expected response mutators in reverse order, got %v", hits)
	}
	if len(call2.Mutations) != 2 {
		t.Fatalf("expected 2 mutations recorded, got %v", call2.Mutations)
	}
}

func TestPipelineHardeningAndEdgeCases(t *testing.T) {
	// Nil Pipeline safety.
	var nilP *Pipeline
	if dec := nilP.RunRequest(
		context.Background(),
		&core.CallContext{},
	); dec.Action != core.ActionAllow {
		t.Fatalf("nil RunRequest got %+v", dec)
	}
	if dec := nilP.RunResponse(
		context.Background(),
		&core.CallContext{},
		&core.JSONRPCMessage{},
	); dec.Action != core.ActionAllow {
		t.Fatalf("nil RunResponse got %+v", dec)
	}

	// Multiple ActionSuspend latches OR RequiresOTP and keep first Code.
	s1 := &stubInterceptor{
		name: "s1",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{
				Action: core.ActionSuspend,
				Code:   core.ErrCodeBidirectional,
				Reason: "risk high",
			}
		},
	}
	s2 := &stubInterceptor{
		name: "s2",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{
				Action:      core.ActionSuspend,
				Code:        core.ErrCodeTaintExfil,
				RequiresOTP: true,
				Reason:      "semantic match",
			}
		},
	}
	pSusp := NewPipeline(nil, s1, nil, s2)
	decS := pSusp.RunRequest(
		context.Background(),
		&core.CallContext{Method: "tools/call"},
	)
	if decS.Action != core.ActionSuspend ||
		!decS.RequiresOTP ||
		decS.Code != core.ErrCodeBidirectional ||
		decS.Reason != "risk high; semantic match" {
		t.Fatalf("unexpected latched suspend decision: %+v", decS)
	}

	// Empty mutation reason still returns ActionMutate; pre-existing Mutations
	// must not trigger a false ActionMutate; nil CallContext is handled safely.
	emptyMut := &stubInterceptor{
		name: "m",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.ActionMutate}
		},
	}
	if dec := NewPipeline(emptyMut).RunRequest(
		context.Background(),
		&core.CallContext{},
	); dec.Action != core.ActionMutate || dec.Reason != "m" {
		t.Fatalf("expected ActionMutate('m'), got %+v", dec)
	}
	if dec := NewPipeline(emptyMut).RunRequest(
		context.Background(),
		nil,
	); dec.Action != core.ActionMutate || dec.Reason != "m" {
		t.Fatalf("expected nil CallContext mutate to succeed, got %+v", dec)
	}
	allowOnly := &stubInterceptor{name: "a"}
	callPreMut := &core.CallContext{Mutations: []string{"earlier"}}
	if dec := NewPipeline(allowOnly).RunRequest(
		context.Background(),
		callPreMut,
	); dec.Action != core.ActionAllow {
		t.Fatalf("pre-existing Mutations triggered false ActionMutate: %+v", dec)
	}

	// Empty stage names fall back to "unknown" in mutations and deny errors.
	unnamed := &stubInterceptor{
		name: "   ",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.DecisionAction("BOGUS")}
		},
		resp: func(
			context.Context,
			*core.CallContext,
			*core.JSONRPCMessage,
		) core.Decision {
			return core.Decision{Action: core.ActionMutate, Reason: "cleaned"}
		},
	}
	decUnnamedReq := NewPipeline(unnamed).RunRequest(
		context.Background(),
		&core.CallContext{},
	)
	if decUnnamedReq.Action != core.ActionDeny ||
		!strings.Contains(decUnnamedReq.Reason, "from unknown") {
		t.Fatalf("expected unknown stage fallback in req deny, got %+v", decUnnamedReq)
	}
	decUnnamedResp := NewPipeline(unnamed).RunResponse(
		context.Background(),
		&core.CallContext{},
		&core.JSONRPCMessage{},
	)
	if decUnnamedResp.Action != core.ActionMutate ||
		decUnnamedResp.Reason != "unknown:cleaned" {
		t.Fatalf("expected unknown:cleaned in resp mutate, got %+v", decUnnamedResp)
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
	if dec := pIso.RunRequest(
		context.Background(),
		&core.CallContext{},
	); dec.Action != core.ActionAllow {
		t.Fatalf("caller slice mutation affected Pipeline: %+v", dec)
	}

	// Unhandled actions fail closed in RunRequest and RunResponse.
	bogus := &stubInterceptor{
		name: "bogus",
		req: func(context.Context, *core.CallContext) core.Decision {
			return core.Decision{Action: core.DecisionAction("UNKNOWN")}
		},
		resp: func(
			context.Context,
			*core.CallContext,
			*core.JSONRPCMessage,
		) core.Decision {
			return core.Decision{
				Action: core.ActionSuspend,
				Reason: "cannot suspend post-exec",
			}
		},
	}
	if dec := NewPipeline(bogus).RunRequest(
		context.Background(),
		&core.CallContext{},
	); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("expected RunRequest unknown action fail closed, got %+v", dec)
	}
	if dec := NewPipeline(bogus).RunResponse(
		context.Background(),
		&core.CallContext{},
		&core.JSONRPCMessage{},
	); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeAuthOrPolicy {
		t.Fatalf("expected RunResponse ActionSuspend fail closed, got %+v", dec)
	}

	// RunResponse ActionDeny short-circuits immediately before earlier stages.
	var respHits []string
	first := &stubInterceptor{name: "first", hits: &respHits}
	respDeny := &stubInterceptor{
		name: "respDeny",
		hits: &respHits,
		resp: func(
			context.Context,
			*core.CallContext,
			*core.JSONRPCMessage,
		) core.Decision {
			return core.Decision{
				Action: core.ActionDeny,
				Code:   core.ErrCodeResponseBlocked,
				Reason: "blocked",
			}
		},
	}
	if dec := NewPipeline(first, respDeny).RunResponse(
		context.Background(),
		&core.CallContext{},
		&core.JSONRPCMessage{},
	); dec.Action != core.ActionDeny ||
		!slices.Equal(respHits, []string{"resp:respDeny"}) {
		t.Fatalf("expected RunResponse deny short-circuit, dec=%+v hits=%v",
			dec, respHits)
	}
}

func TestPipelineCommitRequest(t *testing.T) {
	var nilP *Pipeline
	nilP.CommitRequest(&core.CallContext{})

	var hits []string
	c1 := &stubCommitter{stubInterceptor: stubInterceptor{name: "taint", hits: &hits}}
	nonCommitter := &stubInterceptor{name: "policy", hits: &hits}
	c2 := &stubCommitter{stubInterceptor: stubInterceptor{name: "session", hits: &hits}}

	p := NewPipeline(c1, nonCommitter, c2)
	p.CommitRequest(nil)
	if len(hits) != 0 {
		t.Fatalf("expected nil call CommitRequest to be a no-op, got %v", hits)
	}

	p.CommitRequest(&core.CallContext{Method: "tools/call"})
	if !slices.Equal(hits, []string{"commit:taint", "commit:session"}) {
		t.Fatalf("expected forward commit order, got %v", hits)
	}
}
