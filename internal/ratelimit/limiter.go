package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"golang.org/x/time/rate"
)

const (
	maxLoopEntries   = 8192
	maxBucketEntries = 4096
)

type cacheEntry struct {
	payload   string
	expiresAt time.Time
}

// Limiter enforces per-(client, tool) token-bucket rate limits, identical-call
// loop breaking, and optional retry idempotency caching for TIER_1+ calls.
type Limiter struct {
	getConfig func() *config.Config
	now       func() time.Time

	mu      sync.Mutex
	buckets map[string]*rate.Limiter
	loops   map[string][]time.Time
	cache   map[string]cacheEntry
}

func NewLimiter(getConfig func() *config.Config) *Limiter {
	return &Limiter{
		getConfig: getConfig,
		now:       time.Now,
		buckets:   make(map[string]*rate.Limiter),
		loops:     make(map[string][]time.Time),
		cache:     make(map[string]cacheEntry),
	}
}

func (l *Limiter) Name() string { return "ratelimit" }

func (l *Limiter) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}

	cfg := l.getConfig()
	rlCfg := cfg.Security.RateLimit
	if !config.BoolVal(rlCfg.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	now := l.now()
	rps := rlCfg.RequestsPerSec
	if rps <= 0 {
		rps = 20
	}
	burst := rlCfg.Burst
	if burst <= 0 {
		burst = 40
	}
	loopThreshold := rlCfg.LoopThreshold
	if loopThreshold <= 0 {
		loopThreshold = 3
	}
	loopWindow := 10 * time.Second
	if rlCfg.LoopWindow != "" {
		if d, err := time.ParseDuration(rlCfg.LoopWindow); err == nil && d > 0 {
			loopWindow = d
		}
	}

	// 1. Check idempotency cache first for retried TIER_1+ mutations.
	if idemKey := call.Labels["idempotency_key"]; idemKey != "" && call.CompiledTier.Rank() >= core.Tier1Write.Rank() {
		ck := fmt.Sprintf("%s\x00%s\x00%s\x00%s", call.ClientID, call.UpstreamName, call.ToolName, idemKey)
		l.mu.Lock()
		entry, ok := l.cache[ck]
		if ok && now.After(entry.expiresAt) {
			delete(l.cache, ck)
			ok = false
		}
		l.mu.Unlock()
		if ok {
			call.Labels["idempotency_cached_result"] = entry.payload
			call.Labels["idempotency_cache_hit"] = "true"
			return core.Decision{Action: core.ActionAllow}
		}
	}

	// 2. Per-(client, upstream, tool) token bucket
	bKey := fmt.Sprintf("%s\x00%s\x00%s", call.ClientID, call.UpstreamName, call.ToolName)
	l.mu.Lock()
	lim, exists := l.buckets[bKey]
	if !exists {
		if len(l.buckets) >= maxBucketEntries {
			clear(l.buckets)
		}
		lim = rate.NewLimiter(rate.Limit(rps), burst)
		l.buckets[bKey] = lim
	} else {
		if lim.Limit() != rate.Limit(rps) {
			lim.SetLimitAt(now, rate.Limit(rps))
		}
		if lim.Burst() != burst {
			lim.SetBurstAt(now, burst)
		}
	}
	if !lim.AllowN(now, 1) {
		l.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeRateOrLoop,
			Reason: fmt.Sprintf("rate limit exceeded for %s__%s", call.UpstreamName, call.ToolName),
		}
	}

	// 3. Sliding-window loop breaker on canonical arguments
	canonArgs, err := core.CanonicalizeJSON(call.Arguments)
	if err != nil {
		canonArgs = call.Arguments
	}
	argSum := sha256.Sum256(canonArgs)
	loopKey := fmt.Sprintf("%s\x00%s\x00%s\x00%s", call.SessionKey(), call.UpstreamName, call.ToolName, hex.EncodeToString(argSum[:]))

	cutoff := now.Add(-loopWindow)
	if len(l.loops) >= maxLoopEntries {
		l.pruneExpiredLoopsLocked(cutoff)
	}
	kept := filterAfter(l.loops[loopKey], cutoff)
	if len(kept) >= loopThreshold {
		l.loops[loopKey] = kept
		l.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeRateOrLoop,
			Reason: fmt.Sprintf("loop breaker tripped: identical call %s__%s repeated >%d times in %s", call.UpstreamName, call.ToolName, loopThreshold, loopWindow),
		}
	}
	l.loops[loopKey] = append(kept, now)
	l.mu.Unlock()

	return core.Decision{Action: core.ActionAllow}
}

func filterAfter(hist []time.Time, cutoff time.Time) []time.Time {
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	return kept
}

func (l *Limiter) pruneExpiredLoopsLocked(cutoff time.Time) {
	for k, hist := range l.loops {
		kept := filterAfter(hist, cutoff)
		if len(kept) == 0 {
			delete(l.loops, k)
		} else {
			l.loops[k] = kept
		}
	}
}

func (l *Limiter) OnResponse(_ context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision {
	if call == nil || resp == nil || resp.Error != nil {
		return core.Decision{Action: core.ActionAllow}
	}
	if call.Labels["idempotency_cache_hit"] == "true" {
		return core.Decision{Action: core.ActionAllow}
	}
	idemKey := call.Labels["idempotency_key"]
	if idemKey == "" || call.CompiledTier.Rank() < core.Tier1Write.Rank() {
		return core.Decision{Action: core.ActionAllow}
	}

	cfg := l.getConfig()
	ttl := 60 * time.Second
	if cfg.Security.RateLimit.IdempotencyTTL != "" {
		if d, err := time.ParseDuration(cfg.Security.RateLimit.IdempotencyTTL); err == nil && d > 0 {
			ttl = d
		}
	}

	raw, err := json.Marshal(resp)
	if err != nil {
		return core.Decision{Action: core.ActionAllow}
	}

	ck := fmt.Sprintf("%s\x00%s\x00%s\x00%s", call.ClientID, call.UpstreamName, call.ToolName, idemKey)
	now := l.now()

	l.mu.Lock()
	for k, e := range l.cache {
		if now.After(e.expiresAt) {
			delete(l.cache, k)
		}
	}
	l.cache[ck] = cacheEntry{payload: string(raw), expiresAt: now.Add(ttl)}
	l.mu.Unlock()

	return core.Decision{Action: core.ActionAllow}
}
