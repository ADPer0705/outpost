// Package ratelimit provides per-(client, upstream, tool) token-bucket rate
// limiting, canonical-argument identical-call loop breaking, and retry
// idempotency caching for TIER_1_WRITE+ tool calls.
//
// # Architecture role
//
// [Limiter] implements [core.Interceptor] and sits at the outer boundary of
// [interceptor.Pipeline] (`rateLimit -> policy -> argInspector -> taint ->
// sessionFSM` on requests; `sanitizer -> dlpRedactor -> sessionFSM -> taint ->
// rateLimit` on responses), as wired by `internal/daemon`:
//   - [Limiter.OnRequest] runs first on inbound `tools/call` requests,
//     short-circuiting idempotent retries or failing closed with
//     [core.ActionDeny] and [core.ErrCodeRateOrLoop] (-32014) before policy,
//     argument inspection, or upstream execution.
//   - [Limiter.OnResponse] runs last on outbound responses (after sanitization
//     and DLP redaction) so cached responses for `TIER_1_WRITE`+ retries
//     already reflect scrubbed payloads.
//   - Coordinates with `internal/multiplexer`: `Multiplexer` copies
//     `RequestMeta.IdempotencyKey` into `call.Labels["idempotency_key"]`. On a
//     cache hit, [Limiter.OnRequest] populates
//     `call.Labels["idempotency_cached_result"]` and
//     `call.Labels["idempotency_cache_hit"] = "true"` so `Multiplexer` can
//     replay the stored response without calling the upstream.
//   - Reads [config.RateLimitConfig] dynamically per call via `getConfig()`
//     (`Enabled`, `RequestsPerSec`, `Burst`, `LoopThreshold`, `LoopWindow`,
//     `IdempotencyTTL`).
//
// # Enforcement mechanisms
//
// When enabled (`Enabled` defaults to `true`), [Limiter.OnRequest] applies
// three stages in order:
//  1. Retry idempotency cache: If `call.Labels["idempotency_key"]` is set and
//     `call.CompiledTier` is at least [core.Tier1Write], looks up
//     `(ClientID, UpstreamName, ToolName, idempotency_key)`. Expired entries
//     are evicted on lookup; cache hits return [core.ActionAllow] immediately
//     without consuming rate-limit tokens or advancing loop counters.
//  2. Token-bucket rate limiter: Maintains a `rate.Limiter` per
//     `(ClientID, UpstreamName, ToolName)` (default 20 req/s, burst 40).
//     Existing buckets dynamically apply updated `RequestsPerSec` and `Burst`
//     values. To bound memory, `buckets` is cleared if it reaches
//     `maxBucketEntries` (4096).
//  3. Sliding-window loop breaker: Canonicalizes `call.Arguments` via
//     [core.CanonicalizeJSON] (falling back to raw bytes on error), hashes with
//     SHA-256, and tracks call timestamps per `(SessionKey, UpstreamName,
//     ToolName, argHash)` over `LoopWindow` (default 10s). If at least
//     `LoopThreshold` (default 3) prior calls exist in the window, the call is
//     denied with [core.ErrCodeRateOrLoop] (-32014). Expired keys are swept
//     when `loops` reaches `maxLoopEntries` (8192).
//
// On non-error, non-cache-hit responses for `TIER_1_WRITE`+ calls with an
// `idempotency_key`, [Limiter.OnResponse] sweeps expired cache entries and
// stores the marshaled [core.JSONRPCMessage] for `IdempotencyTTL` (default
// 60s).
//
// # Concurrency and contributor notes
//
// [Limiter] is safe for concurrent use: `buckets`, `loops`, and `cache` are
// protected by a single `sync.Mutex`, and `now` (`time.Now` by default) can be
// overridden in tests for deterministic clock control.
//
// Non-`tools/call` or `nil` calls pass through [Limiter.OnRequest] with
// [core.ActionAllow]. [Limiter.OnResponse] always returns [core.ActionAllow].
// Callers must ensure `getConfig()` returns a non-nil [*config.Config].
package ratelimit
