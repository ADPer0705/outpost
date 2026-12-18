package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"golang.org/x/time/rate"
)

// === Constants & types =======================================================

const (
	maxLoopEntries   = 8192
	maxBucketEntries = 4096
	maxCacheEntries  = 2048

	defaultRequestsPerSec = 20
	defaultBurst          = 40
	defaultLoopThreshold  = 3
	defaultLoopWindow     = 10 * time.Second
	defaultIdempotencyTTL = 60 * time.Second
)

// cacheEntry stores a serialized tool response alongside its canonical request
// argument hash and expiration timestamp.
type cacheEntry struct {
	payload   string
	argHash   string
	expiresAt time.Time
}

// bucketEntry pairs a token-bucket rate limiter with its last access timestamp
// for oldest-entry eviction.
type bucketEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

// Limiter enforces per-(client, upstream, tool) token-bucket rate limits,
// canonical-argument identical-call loop breaking, and retry idempotency
// caching for TIER_1_WRITE+ calls.
//
// In the proxy, Limiter implements `interceptor.Interceptor` at the outer layer
// of `interceptor.Pipeline` (`internal/daemon`) and coordinates with
// `internal/multiplexer` via `call.Labels` (`idempotency_key`,
// `idempotency_cached_result`, `idempotency_cache_hit`).
//
// Limiter is safe for concurrent use (guarding `buckets`, `loops`, and `cache`
// with a `sync.Mutex`) and reads [config.RateLimitConfig] dynamically via
// `getConfig()` on each request/response.
type Limiter struct {
	getConfig func() *config.Config
	now       func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucketEntry
	loops   map[string][]time.Time
	cache   map[string]cacheEntry
}

// === Construction ============================================================

// NewLimiter constructs a Limiter that reads runtime rate-limit, loop-breaker,
// and idempotency settings from getConfig.
//
// In the proxy, `internal/daemon` calls NewLimiter during startup as the first
// interceptor registered in `interceptor.Pipeline`.
//
// getConfig may be nil or return nil, in which case default limits apply.
func NewLimiter(getConfig func() *config.Config) *Limiter {
	return &Limiter{
		getConfig: getConfig,
		now:       time.Now,
		buckets:   make(map[string]*bucketEntry),
		loops:     make(map[string][]time.Time),
		cache:     make(map[string]cacheEntry),
	}
}

// === Interceptor =============================================================

// Name returns the interceptor identifier `"ratelimit"`.
//
// In the proxy, `interceptor.Pipeline` uses Name for logging, audit
// attribution, and diagnostics. This value is constant and does not allocate.
func (l *Limiter) Name() string { return "ratelimit" }

// OnRequest enforces the per-(client, upstream, tool) token bucket, checks the
// TIER_1_WRITE+ idempotency cache (validating canonical argument parity), and
// runs the canonical-argument sliding-window loop breaker on `tools/call`
// requests.
//
// In the proxy, OnRequest runs first in the forward pass of
// `interceptor.Pipeline`, short-circuiting valid idempotent retries via
// `call.Labels["idempotency_cached_result"]` for `internal/multiplexer`,
// denying idempotency key argument mismatches with [core.ErrCodeInvalidParams]
// (-32602), and denying rate/loop violations with [core.ActionDeny] and
// [core.ErrCodeRateOrLoop] (-32014).
//
// Non-`tools/call` methods, nil receivers/calls, and disabled rate-limit
// configs pass through with [core.ActionAllow]. Defaults when config fields
// are invalid or `<= 0`: 20 req/s, burst 40, loop threshold 3, loop window 10s.
func (l *Limiter) OnRequest(_ context.Context, call *core.CallContext) core.Decision {
	if l == nil || call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}

	rlCfg := l.rateLimitConfig()
	if !config.BoolVal(rlCfg.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}

	now := l.currentTime()
	rps := rlCfg.RequestsPerSec
	if !(rps > 0) || math.IsInf(rps, 0) {
		rps = defaultRequestsPerSec
	}
	burst := rlCfg.Burst
	if burst <= 0 {
		burst = defaultBurst
	}
	loopThreshold := rlCfg.LoopThreshold
	if loopThreshold <= 0 {
		loopThreshold = defaultLoopThreshold
	}
	loopWindow := parsePositiveDuration(rlCfg.LoopWindow, defaultLoopWindow)

	// 1. Per-(client, upstream, tool) token bucket.
	bKey := fmt.Sprintf("%s\x00%s\x00%s", call.ClientID, call.UpstreamName, call.ToolName)
	l.mu.Lock()
	if l.buckets == nil {
		l.buckets = make(map[string]*bucketEntry)
	}
	entry, exists := l.buckets[bKey]
	if !exists {
		if len(l.buckets) >= maxBucketEntries {
			evictOldestBucketLocked(l.buckets, call.ClientID+"\x00")
		}
		entry = &bucketEntry{
			lim:      rate.NewLimiter(rate.Limit(rps), burst),
			lastSeen: now,
		}
		l.buckets[bKey] = entry
	} else {
		entry.lastSeen = now
		if entry.lim.Limit() != rate.Limit(rps) {
			entry.lim.SetLimitAt(now, rate.Limit(rps))
		}
		if entry.lim.Burst() != burst {
			entry.lim.SetBurstAt(now, burst)
		}
	}
	if !entry.lim.AllowN(now, 1) {
		l.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeRateOrLoop,
			Reason: fmt.Sprintf("rate limit exceeded for %s__%s", call.UpstreamName, call.ToolName),
		}
	}
	l.mu.Unlock()

	// Canonicalize and hash outside l.mu to keep CPU work off the mutex.
	argHash := canonicalArgHash(call.Arguments)

	l.mu.Lock()

	// 2. Check idempotency cache for retried TIER_1+ mutations.
	var cachedPayload string
	var cacheHit bool
	idemKey := strings.TrimSpace(call.Labels["idempotency_key"])
	if idemKey != "" && call.CompiledTier.Rank() >= core.Tier1Write.Rank() {
		ck := idempotencyCacheKey(call, idemKey)
		entry, ok := l.cache[ck]
		if ok && now.After(entry.expiresAt) {
			delete(l.cache, ck)
			ok = false
		}
		if ok {
			if entry.argHash != argHash {
				l.mu.Unlock()
				return core.Decision{
					Action: core.ActionDeny,
					Code:   core.ErrCodeInvalidParams,
					Reason: "idempotency key reused with different arguments",
				}
			}
			cachedPayload = entry.payload
			cacheHit = true
		}
	}

	// 3. Sliding-window loop breaker on canonical arguments.
	if l.loops == nil {
		l.loops = make(map[string][]time.Time)
	}
	loopKey := fmt.Sprintf(
		"%s\x00%s\x00%s\x00%s",
		call.SessionKey(),
		call.UpstreamName,
		call.ToolName,
		argHash,
	)
	cutoff := now.Add(-loopWindow)
	if len(l.loops) >= maxLoopEntries {
		l.pruneExpiredLoopsLocked(cutoff)
		if _, exists := l.loops[loopKey]; !exists && len(l.loops) >= maxLoopEntries {
			evictOldestLoopLocked(l.loops, call.ClientID+"\x00")
		}
	}
	kept := filterAfter(l.loops[loopKey], cutoff)
	if len(kept) >= loopThreshold {
		l.loops[loopKey] = kept
		l.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeRateOrLoop,
			Reason: fmt.Sprintf(
				"loop breaker tripped: identical call %s__%s repeated >%d times in %s",
				call.UpstreamName,
				call.ToolName,
				loopThreshold,
				loopWindow,
			),
		}
	}
	l.loops[loopKey] = append(kept, now)
	l.mu.Unlock()

	if cacheHit && call.Labels != nil {
		call.Labels["idempotency_cached_result"] = cachedPayload
		call.Labels["idempotency_cache_hit"] = "true"
	}

	return core.Decision{Action: core.ActionAllow}
}

// OnResponse caches successful responses for TIER_1_WRITE+ `tools/call`
// requests carrying an `idempotency_key` label and sweeps expired entries.
//
// In the proxy, OnResponse runs last in the reverse pass of
// `interceptor.Pipeline` (after `internal/sanitizer` and `internal/dlp`), so
// cached payloads already reflect sanitized and DLP-redacted output when
// replayed by `internal/multiplexer`.
//
// Always returns [core.ActionAllow]. Nil receivers/calls/responses,
// non-`tools/call` methods, disabled configs, error responses, cache-hit
// replays, and calls below [core.Tier1Write] are not cached; `IdempotencyTTL`
// defaults to 60s when omitted or invalid, and `cache` is bounded at
// `maxCacheEntries` (2048).
func (l *Limiter) OnResponse(
	_ context.Context,
	call *core.CallContext,
	resp *core.JSONRPCMessage,
) core.Decision {
	if l == nil || call == nil || call.Method != "tools/call" || resp == nil || resp.Error != nil {
		return core.Decision{Action: core.ActionAllow}
	}
	if call.Labels["idempotency_cache_hit"] == "true" {
		return core.Decision{Action: core.ActionAllow}
	}
	idemKey := strings.TrimSpace(call.Labels["idempotency_key"])
	if idemKey == "" || call.CompiledTier.Rank() < core.Tier1Write.Rank() {
		return core.Decision{Action: core.ActionAllow}
	}

	rlCfg := l.rateLimitConfig()
	if !config.BoolVal(rlCfg.Enabled, true) {
		return core.Decision{Action: core.ActionAllow}
	}
	ttl := parsePositiveDuration(rlCfg.IdempotencyTTL, defaultIdempotencyTTL)

	raw, err := json.Marshal(resp)
	if err != nil {
		return core.Decision{Action: core.ActionAllow}
	}

	argHash := canonicalArgHash(call.Arguments)
	ck := idempotencyCacheKey(call, idemKey)
	now := l.currentTime()

	l.mu.Lock()
	if l.cache == nil {
		l.cache = make(map[string]cacheEntry)
	}
	if len(l.cache) >= maxCacheEntries {
		for k, e := range l.cache {
			if now.After(e.expiresAt) {
				delete(l.cache, k)
			}
		}
		if _, exists := l.cache[ck]; !exists && len(l.cache) >= maxCacheEntries {
			evictSoonestCacheLocked(l.cache, call.ClientID+"\x00")
		}
	}
	l.cache[ck] = cacheEntry{
		payload:   string(raw),
		argHash:   argHash,
		expiresAt: now.Add(ttl),
	}
	l.mu.Unlock()

	return core.Decision{Action: core.ActionAllow}
}

// === Helpers =================================================================

// rateLimitConfig returns the current [config.RateLimitConfig] from getConfig,
// or zero values when l or getConfig is nil.
func (l *Limiter) rateLimitConfig() config.RateLimitConfig {
	if l == nil || l.getConfig == nil {
		return config.RateLimitConfig{}
	}
	if cfg := l.getConfig(); cfg != nil {
		return cfg.Security.RateLimit
	}
	return config.RateLimitConfig{}
}

// currentTime returns the current wall-clock time via l.now, falling back to
// time.Now.
func (l *Limiter) currentTime() time.Time {
	if l != nil && l.now != nil {
		return l.now()
	}
	return time.Now()
}

// parsePositiveDuration parses raw as a positive Go duration, returning
// fallback if empty, malformed, or non-positive.
func parsePositiveDuration(raw string, fallback time.Duration) time.Duration {
	if raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

// canonicalArgHash computes the SHA-256 hex digest of canonicalized JSON
// tool arguments (falling back to raw bytes when args are not valid JSON).
func canonicalArgHash(args json.RawMessage) string {
	canonArgs, err := core.CanonicalizeJSON(args)
	if err != nil {
		canonArgs = args
	}
	sum := sha256.Sum256(canonArgs)
	return hex.EncodeToString(sum[:])
}

// idempotencyCacheKey formats the composite session/tool/idempotency-key
// map key used inside `l.cache`.
func idempotencyCacheKey(call *core.CallContext, idemKey string) string {
	return fmt.Sprintf(
		"%s\x00%s\x00%s\x00%s",
		call.SessionKey(),
		call.UpstreamName,
		call.ToolName,
		idemKey,
	)
}

// filterAfter returns the slice of timestamps strictly after cutoff using
// hist's backing array in place.
func filterAfter(hist []time.Time, cutoff time.Time) []time.Time {
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	return kept
}

// pruneExpiredLoopsLocked drops timestamps on or before cutoff from l.loops
// and deletes empty entries while l.mu is held.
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

// isEarlierKey orders eviction candidates deterministically by timestamp and
// then lexicographical key tie-breaking.
func isEarlierKey(ts time.Time, key string, bestTS time.Time, bestKey string) bool {
	if bestKey == "" {
		return true
	}
	if ts.Before(bestTS) {
		return true
	}
	return ts.Equal(bestTS) && key < bestKey
}

// evictOldestBucketLocked removes the stalest bucket entry, preferring entries
// scoped to clientPrefix before evicting globally while l.mu is held.
func evictOldestBucketLocked(buckets map[string]*bucketEntry, clientPrefix string) {
	var (
		clientKey  string
		clientTime time.Time
		globalKey  string
		globalTime time.Time
	)
	for k, e := range buckets {
		if isEarlierKey(e.lastSeen, k, globalTime, globalKey) {
			globalKey = k
			globalTime = e.lastSeen
		}
		if strings.HasPrefix(k, clientPrefix) &&
			isEarlierKey(e.lastSeen, k, clientTime, clientKey) {
			clientKey = k
			clientTime = e.lastSeen
		}
	}
	if clientKey != "" {
		delete(buckets, clientKey)
	} else if globalKey != "" {
		delete(buckets, globalKey)
	}
}

// evictOldestLoopLocked removes the loop history with the oldest latest-call
// timestamp, preferring clientPrefix before falling back globally.
func evictOldestLoopLocked(loops map[string][]time.Time, clientPrefix string) {
	var (
		clientKey  string
		clientTime time.Time
		globalKey  string
		globalTime time.Time
	)
	for k, hist := range loops {
		var latest time.Time
		if len(hist) > 0 {
			latest = hist[len(hist)-1]
		}
		if isEarlierKey(latest, k, globalTime, globalKey) {
			globalKey = k
			globalTime = latest
		}
		if strings.HasPrefix(k, clientPrefix) &&
			isEarlierKey(latest, k, clientTime, clientKey) {
			clientKey = k
			clientTime = latest
		}
	}
	if clientKey != "" {
		delete(loops, clientKey)
	} else if globalKey != "" {
		delete(loops, globalKey)
	}
}

// evictSoonestCacheLocked removes the soonest-expiring idempotency entry,
// preferring entries owned by clientPrefix before evicting globally.
func evictSoonestCacheLocked(cache map[string]cacheEntry, clientPrefix string) {
	var (
		clientKey string
		clientExp time.Time
		globalKey string
		globalExp time.Time
	)
	for k, e := range cache {
		if isEarlierKey(e.expiresAt, k, globalExp, globalKey) {
			globalKey = k
			globalExp = e.expiresAt
		}
		if strings.HasPrefix(k, clientPrefix) &&
			isEarlierKey(e.expiresAt, k, clientExp, clientKey) {
			clientKey = k
			clientExp = e.expiresAt
		}
	}
	if clientKey != "" {
		delete(cache, clientKey)
	} else if globalKey != "" {
		delete(cache, globalKey)
	}
}
