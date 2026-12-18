package ratelimit

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// === Rate Limit, Loop Breaker, and Idempotency Tests =========================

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

	// 1. Loop breaker blocks 4th identical call within 10s.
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
		if i == 4 &&
			(dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop) {
			t.Fatalf("expected 4th identical call blocked -32014, got %+v", dec)
		}
	}

	// 2. Idempotency cache stores TIER_1+ response and replays it on retry,
	// while repeated cache-hit retries still trip the loop breaker.
	makeWrite := func() *core.CallContext {
		return &core.CallContext{
			ClientID:     "c1",
			SessionID:    "s1",
			Method:       "tools/call",
			UpstreamName: "gh",
			ToolName:     "create_issue",
			CompiledTier: core.Tier1Write,
			Arguments:    json.RawMessage(`{"title":"bug"}`),
			Labels:       map[string]string{"idempotency_key": "req-123"},
		}
	}
	callWrite := makeWrite()
	if dec := lim.OnRequest(context.Background(), callWrite); dec.Action != core.ActionAllow {
		t.Fatalf("first write denied: %+v", dec)
	}
	lim.OnResponse(context.Background(), callWrite, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Result:  json.RawMessage(`{"issue":42}`),
	})

	for i := 2; i <= 4; i++ {
		retryCall := makeWrite()
		dec := lim.OnRequest(context.Background(), retryCall)
		if i <= 3 {
			if dec.Action != core.ActionAllow {
				t.Fatalf("retry %d denied: %+v", i, dec)
			}
			if retryCall.Labels["idempotency_cached_result"] == "" ||
				retryCall.Labels["idempotency_cache_hit"] != "true" {
				t.Fatalf("retry %d missing cache hit labels: %+v", i, retryCall.Labels)
			}
		} else if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
			t.Fatalf("expected 4th retry tripped by loop breaker, got %+v", dec)
		}
	}

	// 3. Stale loop keys are pruned cleanly on sweep.
	lim.mu.Lock()
	lim.pruneExpiredLoopsLocked(now.Add(20 * time.Second))
	loopLen := len(lim.loops)
	lim.mu.Unlock()
	if loopLen != 0 {
		t.Fatalf("expected expired loop keys pruned, got %d remaining", loopLen)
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
		if dec := lim.OnRequest(
			context.Background(), newCall("c1", "read_file", i),
		); dec.Action != core.ActionAllow {
			t.Fatalf("burst call %d denied: %+v", i, dec)
		}
	}
	if dec := lim.OnRequest(
		context.Background(), newCall("c1", "read_file", 3),
	); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
		t.Fatalf("expected rate limit deny -32014, got %+v", dec)
	}

	// Advancing clock by 1s refills 1 token.
	now = now.Add(time.Second)
	if dec := lim.OnRequest(
		context.Background(), newCall("c1", "read_file", 4),
	); dec.Action != core.ActionAllow {
		t.Fatalf("expected refilled token allowed, got %+v", dec)
	}

	// Dynamic config raises Burst on existing bucket beyond old burst=2.
	cfg.Security.RateLimit.RequestsPerSec = 10
	cfg.Security.RateLimit.Burst = 5
	// First call at same timestamp updates limit/burst (0 tokens -> denied).
	_ = lim.OnRequest(context.Background(), newCall("c1", "read_file", 5))
	// Advance 500ms at 10 req/s -> 5 tokens refilled up to new Burst=5.
	now = now.Add(500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if dec := lim.OnRequest(
			context.Background(), newCall("c1", "read_file", 6+i),
		); dec.Action != core.ActionAllow {
			t.Fatalf("expected burst=5 call %d allowed, got %+v", i, dec)
		}
	}

	// Non-finite RequestsPerSec (NaN / +Inf) fall back cleanly to default 20/s.
	for _, badRPS := range []float64{math.NaN(), math.Inf(1)} {
		cfg.Security.RateLimit.RequestsPerSec = badRPS
		cfg.Security.RateLimit.Burst = 1
		c := newCall("nan-client-"+fmt.Sprint(badRPS), "read_file", 1)
		if dec := lim.OnRequest(context.Background(), c); dec.Action != core.ActionAllow {
			t.Fatalf("non-finite RPS=%v unexpectedly failed first call: %+v",
				badRPS, dec)
		}
		c2 := newCall("nan-client-"+fmt.Sprint(badRPS), "read_file", 2)
		if dec := lim.OnRequest(context.Background(), c2); dec.Action != core.ActionDeny {
			t.Fatalf("non-finite RPS=%v did not enforce burst=1 limit: %+v",
				badRPS, dec)
		}
	}
	cfg.Security.RateLimit.RequestsPerSec = 100
	cfg.Security.RateLimit.Burst = 100

	// Filling beyond maxBucketEntries bounds the bucket map.
	for i := 0; i < maxBucketEntries+10; i++ {
		call := newCall(fmt.Sprintf("client-%d", i), "read_file", i)
		if dec := lim.OnRequest(context.Background(), call); dec.Action != core.ActionAllow {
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

	writeCall := func(client, args, idemKey string, tier core.BlastRadius) *core.CallContext {
		labels := map[string]string{}
		if idemKey != "" {
			labels["idempotency_key"] = idemKey
		}
		return &core.CallContext{
			ClientID:     client,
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
	c1 := writeCall("c1", `{"a":1,"b":2}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), c1); dec.Action != core.ActionAllow {
		t.Fatalf("initial call denied: %+v", dec)
	}
	lim.OnResponse(context.Background(), c1, &core.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Result:  json.RawMessage(`{"ok":true}`),
	})

	// Reusing the same key with different args is denied (-32602).
	mismatch := writeCall("c1", `{"a":1,"b":999}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(
		context.Background(), mismatch,
	); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 on idempotency arg mismatch, got %+v", dec)
	}

	// Reusing key with equivalent canonical args (reordered) hits cache.
	replay := writeCall("c1", `{"b":2,"a":1}`, " k-1 ", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), replay); dec.Action != core.ActionAllow {
		t.Fatalf("expected canonical replay allowed, got %+v", dec)
	}
	if replay.Labels["idempotency_cache_hit"] != "true" ||
		replay.Labels["idempotency_cached_result"] == "" {
		t.Fatalf("expected cache hit labels populated, got %+v", replay.Labels)
	}

	// Cache hits still consume token-bucket tokens (burst=3 now empty).
	flood := writeCall("c1", `{"a":1,"b":2}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(
		context.Background(), flood,
	); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
		t.Fatalf("expected cache-hit flood rate-limited (-32014), got %+v", dec)
	}

	// Advancing clock past IdempotencyTTL expires and evicts the entry.
	now = now.Add(11 * time.Second)
	cfg.Security.RateLimit.Burst = 100
	cfg.Security.RateLimit.RequestsPerSec = 100
	afterTTL := writeCall("c1", `{"a":1,"b":2}`, "k-1", core.Tier1Write)
	if dec := lim.OnRequest(context.Background(), afterTTL); dec.Action != core.ActionAllow {
		t.Fatalf("expected post-TTL call allowed, got %+v", dec)
	}
	if afterTTL.Labels["idempotency_cache_hit"] != "" {
		t.Fatal("expected expired idempotency entry not to hit")
	}

	// TIER_0_READ, error, replay, blank key, and non-tools/call skip cache.
	readCall := writeCall("c1", `{"a":1}`, "k-read", core.Tier0Read)
	okMsg := &core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{}`)}
	lim.OnResponse(context.Background(), readCall, okMsg)

	errCall := writeCall("c1", `{"a":1}`, "k-err", core.Tier1Write)
	errMsg := &core.JSONRPCMessage{
		JSONRPC: "2.0",
		Error:   &core.JSONRPCError{Code: -32000, Message: "boom"},
	}
	lim.OnResponse(context.Background(), errCall, errMsg)

	replayRespCall := writeCall("c1", `{"a":1}`, "k-replay", core.Tier1Write)
	replayRespCall.Labels["idempotency_cache_hit"] = "true"
	lim.OnResponse(context.Background(), replayRespCall, okMsg)

	blankKeyCall := writeCall("c1", `{"a":1}`, "   ", core.Tier1Write)
	lim.OnResponse(context.Background(), blankKeyCall, okMsg)

	listCall := writeCall("c1", `{"a":1}`, "k-list", core.Tier1Write)
	listCall.Method = "tools/list"
	lim.OnResponse(context.Background(), listCall, okMsg)

	lim.mu.Lock()
	for _, k := range []string{"k-read", "k-err", "k-replay", "   ", "", "k-list"} {
		if _, ok := lim.cache[idempotencyCacheKey(readCall, k)]; ok {
			lim.mu.Unlock()
			t.Fatalf("unexpected cache entry for %q", k)
		}
	}
	lim.mu.Unlock()

	// Seed protected clientB entry, then have clientA overflow maxCacheEntries:
	// per-client preference evicts clientA before disturbing clientB.
	cB := writeCall("clientB", `{"b":1}`, "keep-b", core.Tier1Write)
	now = now.Add(time.Millisecond)
	lim.OnResponse(context.Background(), cB, okMsg)
	keepBKey := idempotencyCacheKey(cB, "keep-b")

	for i := 0; i < maxCacheEntries+10; i++ {
		now = now.Add(time.Millisecond)
		c := writeCall("clientA", fmt.Sprintf(`{"i":%d}`, i), fmt.Sprintf("bulk-%d", i),
			core.Tier1Write)
		lim.OnResponse(context.Background(), c, okMsg)
	}
	lim.mu.Lock()
	cLen := len(lim.cache)
	_, bSurvived := lim.cache[keepBKey]
	lim.mu.Unlock()
	if cLen > maxCacheEntries {
		t.Fatalf("cache exceeded cap %d: got %d", maxCacheEntries, cLen)
	}
	if !bSurvived {
		t.Fatal("expected clientB entry to survive clientA cache churn eviction")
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
		if dec := lim.OnRequest(
			context.Background(), makeCall("s1", 1),
		); dec.Action != core.ActionAllow {
			t.Fatalf("call %d denied: %+v", i, dec)
		}
	}
	if dec := lim.OnRequest(
		context.Background(), makeCall("s1", 1),
	); dec.Action != core.ActionDeny || dec.Code != core.ErrCodeRateOrLoop {
		t.Fatalf("expected loop breaker deny, got %+v", dec)
	}

	// Different session is isolated and allowed.
	if dec := lim.OnRequest(
		context.Background(), makeCall("s2", 1),
	); dec.Action != core.ActionAllow {
		t.Fatalf("different session denied: %+v", dec)
	}

	// Advancing past LoopWindow allows s1 again.
	now = now.Add(6 * time.Second)
	if dec := lim.OnRequest(
		context.Background(), makeCall("s1", 1),
	); dec.Action != core.ActionAllow {
		t.Fatalf("expected post-window call allowed, got %+v", dec)
	}

	// Unexpired unique churn past maxLoopEntries stays strictly bounded.
	for i := 0; i < maxLoopEntries+20; i++ {
		if dec := lim.OnRequest(
			context.Background(), makeCall("churn", i),
		); dec.Action != core.ActionAllow {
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

func TestLimiterDisabledNilSafetyAndConcurrency(t *testing.T) {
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

	// Disabled RateLimit bypasses OnRequest limits and OnResponse caching.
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
		lim.OnResponse(
			context.Background(),
			call,
			&core.JSONRPCMessage{JSONRPC: "2.0", Result: json.RawMessage(`{}`)},
		)
	}
	lim.mu.Lock()
	cacheLen := len(lim.cache)
	lim.mu.Unlock()
	if cacheLen != 0 {
		t.Fatalf("expected no cache writes when disabled, got %d", cacheLen)
	}

	// Nil receiver, nil getConfig, zero-value Limiter, nil call/resp safety.
	var nilLim *Limiter
	sampleCall := &core.CallContext{
		Method: "tools/call", UpstreamName: "fs", ToolName: "read_file",
	}
	if dec := nilLim.OnRequest(
		context.Background(), sampleCall,
	); dec.Action != core.ActionAllow {
		t.Fatalf("nil Limiter OnRequest should allow, got %+v", dec)
	}
	if dec := nilLim.OnResponse(
		context.Background(), sampleCall, &core.JSONRPCMessage{},
	); dec.Action != core.ActionAllow {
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
		if dec := l.OnRequest(
			context.Background(), &core.CallContext{Method: "tools/list"},
		); dec.Action != core.ActionAllow {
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

	// Concurrent OnRequest + OnResponse calls must stay race-free.
	raceLim := NewLimiter(func() *config.Config { return &config.Config{} })
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				c := &core.CallContext{
					ClientID:     fmt.Sprintf("rc-%d", id),
					SessionID:    "rs",
					Method:       "tools/call",
					UpstreamName: "gh",
					ToolName:     "create_issue",
					CompiledTier: core.Tier1Write,
					Arguments:    json.RawMessage(fmt.Sprintf(`{"g":%d,"i":%d}`, id, i)),
					Labels:       map[string]string{"idempotency_key": fmt.Sprintf("k-%d", i%5)},
				}
				_ = raceLim.OnRequest(context.Background(), c)
				_ = raceLim.OnResponse(context.Background(), c, &core.JSONRPCMessage{
					JSONRPC: "2.0",
					Result:  json.RawMessage(`{"ok":true}`),
				})
			}
		}(g)
	}
	wg.Wait()
}
