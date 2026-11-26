package ratelimit

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestLoopBreakerAndIdempotencyCache(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			RateLimit: config.RateLimitConfig{
				RequestsPerSec: 100,
				Burst:          100,
				LoopThreshold:  3,
				LoopWindow:     "10s",
				IdempotencyTTL: "60s",
			},
		},
	}
	now := time.Unix(1_700_000_000, 0)
	lim := NewLimiter(func() *config.Config { return cfg })
	lim.now = func() time.Time { return now }

	// 1. Loop breaker blocks 4th identical call within 10s (even with reordered JSON keys)
	for i := 1; i <= 4; i++ {
		args := json.RawMessage(`{"a":1,"b":2}`)
		if i == 4 {
			args = json.RawMessage(`{"b":2,"a":1}`)
		}
		call := &core.CallContext{
			ClientID:     "c1",
			SessionID:    "s1",
			Method:       "tools/call",
			UpstreamName: "fs",
			ToolName:     "read_file",
			Arguments:    args,
			Labels:       map[string]string{},
		}
		dec := lim.OnRequest(context.Background(), call)
		if i <= 3 && dec.Action != core.ActionAllow {
			t.Fatalf("call %d unexpectedly blocked: %+v", i, dec)
		}
		if i == 4 && (dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop) {
			t.Fatalf("expected 4th identical call blocked with -32014, got %+v", dec)
		}
	}

	// 2. Idempotency cache stores TIER_1+ response and replays it on retry
	callWrite := &core.CallContext{
		ClientID:     "c1",
		SessionID:    "s1",
		Method:       "tools/call",
		UpstreamName: "gh",
		ToolName:     "create_issue",
		CompiledTier: core.Tier1Write,
		Arguments:    json.RawMessage(`{"title":"bug"}`),
		Labels:       map[string]string{"idempotency_key": "req-123"},
	}
	if dec := lim.OnRequest(context.Background(), callWrite); dec.Action != core.ActionAllow {
		t.Fatalf("first write denied: %+v", dec)
	}
	lim.OnResponse(context.Background(), callWrite, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Result:  json.RawMessage(`{"issue":42}`),
	})

	retryCall := &core.CallContext{
		ClientID:     "c1",
		SessionID:    "s1",
		Method:       "tools/call",
		UpstreamName: "gh",
		ToolName:     "create_issue",
		CompiledTier: core.Tier1Write,
		Arguments:    json.RawMessage(`{"title":"bug"}`),
		Labels:       map[string]string{"idempotency_key": "req-123"},
	}
	if dec := lim.OnRequest(context.Background(), retryCall); dec.Action != core.ActionAllow {
		t.Fatalf("retry write denied: %+v", dec)
	}
	if retryCall.Labels["idempotency_cached_result"] == "" {
		t.Fatal("expected idempotency_cached_result populated on retry")
	}

	// 3. Stale loop keys are pruned cleanly on sweep without unbounded map growth
	lim.mu.Lock()
	lim.pruneExpiredLoopsLocked(now.Add(20 * time.Second))
	loopLen := len(lim.loops)
	lim.mu.Unlock()
	if loopLen != 0 {
		t.Fatalf("expected all expired loop keys pruned, got %d remaining", loopLen)
	}
}
