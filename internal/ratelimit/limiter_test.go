package ratelimit

import (
	"context"
	"encoding/json"
	"fmt"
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

func TestTokenBucketRateLimitDynamicConfigAndCap(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			RateLimit: config.RateLimitConfig{
				RequestsPerSec: 1,
				Burst:          2,
				LoopThreshold:  100,
			},
		},
	}
	now := time.Unix(1_700_000_000, 0)
	lim := NewLimiter(func() *config.Config { return cfg })
	lim.now = func() time.Time { return now }

	newCall := func(client, tool string, n int) *core.CallContext {
		return &core.CallContext{
			ClientID:     client,
			SessionID:    "s1",
			Method:       "tools/call",
			UpstreamName: "fs",
			ToolName:     tool,
			Arguments:    json.RawMessage(fmt.Sprintf(`{"n":%d}`, n)),
			Labels:       map[string]string{},
		}
	}

	// Burst of 2 succeeds, 3rd immediate call is rate-limited.
	for i := 1; i <= 2; i++ {
		if dec := lim.OnRequest(context.Background(), newCall("c1", "read_file", i)); dec.Action != core.ActionAllow {
			t.Fatalf("burst call %d denied: %+v", i, dec)
		}
	}
	if dec := lim.OnRequest(context.Background(), newCall("c1", "read_file", 3)); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
		t.Fatalf("expected rate limit deny -32014, got %+v", dec)
	}

	// Advancing clock by 1s refills 1 token.
	now = now.Add(time.Second)
	if dec := lim.OnRequest(context.Background(), newCall("c1", "read_file", 4)); dec.Action != core.ActionAllow {
		t.Fatalf("expected refilled token allowed, got %+v", dec)
	}

	// Dynamic config update raises Burst on existing bucket (allowing refilling beyond old burst=2).
	cfg.Security.RateLimit.RequestsPerSec = 10
	cfg.Security.RateLimit.Burst = 5
	// First call at same timestamp updates limit/burst (token count is 0, so denied).
	_ = lim.OnRequest(context.Background(), newCall("c1", "read_file", 5))
	// Advance 500ms at 10 req/s -> 5 tokens refilled up to new Burst=5; all 5 succeed immediately.
	now = now.Add(500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if dec := lim.OnRequest(context.Background(), newCall("c1", "read_file", 6+i)); dec.Action != core.ActionAllow {
			t.Fatalf("expected burst=5 call %d allowed, got %+v", i, dec)
		}
	}

	// Filling beyond maxBucketEntries bounds the bucket map.
	for i := 0; i < maxBucketEntries+10; i++ {
		if dec := lim.OnRequest(context.Background(), newCall(fmt.Sprintf("client-%d", i), "read_file", i)); dec.Action != core.ActionAllow {
			t.Fatalf("client-%d denied: %+v", i, dec)
		}
	}
	lim.mu.Lock()
	bLen := len(lim.buckets)
	lim.mu.Unlock()
	if bLen > maxBucketEntries {
		t.Fatalf("buckets exceeded cap %d: got %d", maxBucketEntries, bLen)
	}
}

func TestIdempotencyArgMismatchTTLCacheRulesAndCap(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			RateLimit: config.RateLimitConfig{
				RequestsPerSec: 1,
				Burst:          3,
				LoopThreshold:  10,
				IdempotencyTTL: "10s",
			},
		},
	}
	now := time.Unix(1_700_000_000, 0)
	lim := NewLimiter(func() *config.Config { return cfg })
	lim.now = func() time.Time { return now }

	writeCall := func(args string, idemKey string, tier core.BlastRadius) *core.CallContext {
		labels := map[string]string{}
		if idemKey != "" {
			labels["idempotency_key"] = idemKey
		}
		return &core.CallContext{
			ClientID:     "c1",
			SessionID:    "s1",
			Method:       "tools/call",
			UpstreamName: "gh",
			ToolName:     "create_issue",
			CompiledTier: tier,
			Arguments:    json.RawMessage(args),
			Labels:       labels,
		}
	}

	// Seed cache with a TIER_1_WRITE response.
	c1 := writeCall(`{"a":1,"b":2}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), c1); dec.Action != core.ActionAllow {
		t.Fatalf("initial call denied: %+v", dec)
	}
	lim.OnResponse(context.Background(), c1, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Result:  json.RawMessage(`{"ok":true}`),
	})

	// Reusing the same key with DIFFERENT arguments is denied with ErrCodeInvalidParams (-32602).
	mismatch := writeCall(`{"a":1,"b":999}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), mismatch); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 on idempotency arg mismatch, got %+v", dec)
	}

	// Reusing the same key with equivalent canonical arguments (reordered keys) hits the cache.
	replay := writeCall(`{"b":2,"a":1}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), replay); dec.Action != core.ActionAllow {
		t.Fatalf("expected canonical replay allowed, got %+v", dec)
	}
	if replay.Labels["idempotency_cache_hit"] != "true" || replay.Labels["idempotency_cached_result"] == "" {
		t.Fatalf("expected cache hit labels populated, got %+v", replay.Labels)
	}

	// Even cache hits consume token-bucket tokens (burst=3 was consumed by c1, mismatch, replay).
	flood := writeCall(`{"a":1,"b":2}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), flood); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
		t.Fatalf("expected cache-hit flood rate-limited (-32014), got %+v", dec)
	}

	// Advance clock past IdempotencyTTL: entry expires and is evicted on lookup.
	now = now.Add(11 * time.Second)
	cfg.Security.RateLimit.Burst = 100
	cfg.Security.RateLimit.RequestsPerSec = 100
	afterTTL := writeCall(`{"a":1,"b":2}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), afterTTL); dec.Action != core.ActionAllow {
		t.Fatalf("expected post-TTL call allowed, got %+v", dec)
	}
	if afterTTL.Labels["idempotency_cache_hit"] != "" {
		t.Fatal("expected expired idempotency entry not to hit")
	}

	// TIER_0_READ, error responses, and replay responses are not cached.
	readCall := writeCall(`{"a":1}`, "k-read", core.Tier0Read)
	lim.OnResponse(context.Background(), readCall, &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{}`)})
	errCall := writeCall(`{"a":1}`, "k-err", core.Tier1Write)
	lim.OnResponse(context.Background(), errCall, &core.JSONRPCMessage{JSONRPC: "2.0", Error: &core.JSONRPCError{Code: -32000, Message: "boom"}})
	replayRespCall := writeCall(`{"a":1}`, "k-replay", core.Tier1Write)
	replayRespCall.Labels["idempotency_cache_hit"] = "true"
	lim.OnResponse(context.Background(), replayRespCall, &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{}`)})

	lim.mu.Lock()
	for _, k := range []string{"k-read", "k-err", "k-replay"} {
		if _, ok := lim.cache[idempotencyCacheKey(readCall, k)]; ok {
			lim.mu.Unlock()
			t.Fatalf("unexpected cache entry for %s", k)
		}
	}
	lim.mu.Unlock()

	// Filling cache past maxCacheEntries evicts oldest-expiring entry and bounds size.
	for i := 0; i < maxCacheEntries+10; i++ {
		now = now.Add(time.Millisecond)
		c := writeCall(fmt.Sprintf(`{"i":%d}`, i), fmt.Sprintf("bulk-%d", i), core.Tier1Write)
		lim.OnResponse(context.Background(), c, &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{"ok":true}`)})
	}
	lim.mu.Lock()
	cLen := len(lim.cache)
	lim.mu.Unlock()
	if cLen > maxCacheEntries {
		t.Fatalf("cache exceeded cap %d: got %d", maxCacheEntries, cLen)
	}
}

func TestLoopBreakerWindowExpirySessionIsolationAndUnexpiredCap(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			RateLimit: config.RateLimitConfig{
				RequestsPerSec: 100_000,
				Burst:          100_000,
				LoopThreshold:  2,
				LoopWindow:     "5s",
			},
		},
	}
	now := time.Unix(1_700_000_000, 0)
	lim := NewLimiter(func() *config.Config { return cfg })
	lim.now = func() time.Time { return now }

	makeCall := func(session string, arg int) *core.CallContext {
		return &core.CallContext{
			ClientID:     "c1",
			SessionID:    session,
			Method:       "tools/call",
			UpstreamName: "fs",
			ToolName:     "read_file",
			Arguments:    json.RawMessage(fmt.Sprintf(`{"n":%d}`, arg)),
			Labels:       map[string]string{},
		}
	}

	// 2 calls allowed, 3rd in window denied.
	for i := 1; i <= 2; i++ {
		if dec := lim.OnRequest(context.Background(), makeCall("s1", 1)); dec.Action != core.ActionAllow {
			t.Fatalf("call %d denied: %+v", i, dec)
		}
	}
	if dec := lim.OnRequest(context.Background(), makeCall("s1", 1)); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
		t.Fatalf("expected loop breaker deny, got %+v", dec)
	}

	// Different session is isolated and allowed.
	if dec := lim.OnRequest(context.Background(), makeCall("s2", 1)); dec.Action != core.ActionAllow {
		t.Fatalf("different session denied: %+v", dec)
	}

	// Advancing past LoopWindow allows s1 again.
	now = now.Add(6 * time.Second)
	if dec := lim.OnRequest(context.Background(), makeCall("s1", 1)); dec.Action != core.ActionAllow {
		t.Fatalf("expected post-window call allowed, got %+v", dec)
	}

	// Unexpired unique churn past maxLoopEntries stays strictly bounded.
	for i := 0; i < maxLoopEntries+20; i++ {
		if dec := lim.OnRequest(context.Background(), makeCall("churn", i)); dec.Action != core.ActionAllow {
			t.Fatalf("unique call %d denied: %+v", i, dec)
		}
	}
	lim.mu.Lock()
	lLen := len(lim.loops)
	lim.mu.Unlock()
	if lLen > maxLoopEntries {
		t.Fatalf("loops exceeded cap %d: got %d", maxLoopEntries, lLen)
	}
}

func TestLimiterDisabledAndNilSafety(t *testing.T) {
	disabled := false
	cfg := &config.Config{
		Security: config.SecurityConfig{
			RateLimit: config.RateLimitConfig{
				Enabled:        &disabled,
				RequestsPerSec: 1,
				Burst:          1,
				LoopThreshold:  1,
			},
		},
	}
	lim := NewLimiter(func() *config.Config { return cfg })

	if lim.Name() != "ratelimit" {
		t.Fatalf("unexpected Name(): %q", lim.Name())
	}

	// Disabled RateLimit bypasses both OnRequest limits and OnResponse caching.
	for i := 0; i < 5; i++ {
		call := &core.CallContext{
			ClientID:     "c1",
			SessionID:    "s1",
			Method:       "tools/call",
			UpstreamName: "gh",
			ToolName:     "create_issue",
			CompiledTier: core.Tier1Write,
			Arguments:    json.RawMessage(`{"x":1}`),
			Labels:       map[string]string{"idempotency_key": "disabled-k"},
		}
		if dec := lim.OnRequest(context.Background(), call); dec.Action != core.ActionAllow {
			t.Fatalf("disabled limiter denied call %d: %+v", i, dec)
		}
		lim.OnResponse(context.Background(), call, &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{}`)})
	}
	lim.mu.Lock()
	cacheLen := len(lim.cache)
	lim.mu.Unlock()
	if cacheLen != 0 {
		t.Fatalf("expected no cache writes when disabled, got %d", cacheLen)
	}

	// Nil receiver, nil getConfig, nil config return, zero-value Limiter, nil call/resp, non-tools/call.
	var nilLim *Limiter
	sampleCall := &core.CallContext{Method: "tools/call", UpstreamName: "fs", ToolName: "read_file"}
	if dec := nilLim.OnRequest(context.Background(), sampleCall); dec.Action != core.ActionAllow {
		t.Fatalf("nil Limiter OnRequest should allow, got %+v", dec)
	}
	if dec := nilLim.OnResponse(context.Background(), sampleCall, &core.JSONRPCMessage{}); dec.Action != core.ActionAllow {
		t.Fatalf("nil Limiter OnResponse should allow, got %+v", dec)
	}

	for _, l := range []*Limiter{
		NewLimiter(nil),
		NewLimiter(func() *config.Config { return nil }),
		{},
	} {
		if dec := l.OnRequest(context.Background(), nil); dec.Action != core.ActionAllow {
			t.Fatalf("nil call should allow: %+v", dec)
		}
		if dec := l.OnRequest(context.Background(), &core.CallContext{Method: "tools/list"}); dec.Action != core.ActionAllow {
			t.Fatalf("non-tools/call should allow: %+v", dec)
		}
		if dec := l.OnRequest(context.Background(), &core.CallContext{
			ClientID: "c1", Method: "tools/call", UpstreamName: "fs", ToolName: "read_file",
		}); dec.Action != core.ActionAllow {
			t.Fatalf("default config call should allow: %+v", dec)
		}
		if dec := l.OnResponse(context.Background(), nil, nil); dec.Action != core.ActionAllow {
			t.Fatalf("nil response should allow: %+v", dec)
		}
	}
}
