// Package ratelimit provides per-(client, upstream, tool) token-bucket rate
// limiting, canonical-argument identical-call loop breaking, and retry
// idempotency caching for TIER_1_WRITE+ tool calls.
//
// # Architecture role
//
// [Limiter] implements `interceptor.Interceptor` and sits at the outer boundary
// of `interceptor.Pipeline` (`rateLimit -> policy -> argInspector -> taint ->
// sessionFSM` on requests; `sanitizer -> dlpRedactor -> sessionFSM -> taint ->
// rateLimit` on responses), as wired by `internal/daemon`:
//   - [Limiter.OnRequest] runs first on inbound `tools/call` requests,
//     enforcing token-bucket limits, short-circuiting validated idempotent
//     retries, or failing closed with [core.ActionDeny] and
//     [core.ErrCodeRateOrLoop] (-32014) / [core.ErrCodeInvalidParams] (-32602).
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
//  1. Token-bucket rate limiter: Maintains a `rate.Limiter` per
//     `(ClientID, UpstreamName, ToolName)` (default 20 req/s, burst 40).
//     Non-finite (`NaN`/`Inf`) or `<= 0` rates fall back safely to defaults.
//     Existing buckets apply updated `RequestsPerSec` and `Burst` values. When
//     `buckets` reaches `maxBucketEntries` (4096), the oldest bucket is
//     evicted (preferring the current client's oldest bucket before falling
//     back globally). Checked before idempotency replay so cached keys cannot
//     be used to flood the pipeline.
//  2. Retry idempotency cache: If `call.Labels["idempotency_key"]` is non-empty
//     after trimming and `call.CompiledTier` is at least [core.Tier1Write],
//     looks up `(SessionKey, UpstreamName, ToolName, idempotency_key)` and
//     compares the canonical argument SHA-256 hash. Expired entries are
//     evicted on lookup; matching retries remain subject to the stage-3 loop
//     breaker before populating `idempotency_cached_result` /
//     `idempotency_cache_hit` and returning [core.ActionAllow], whereas reusing
//     a live key with different arguments is denied with
//     [core.ErrCodeInvalidParams] (-32602).
//  3. Sliding-window loop breaker: Canonicalizes `call.Arguments` via
//     [core.CanonicalizeJSON] (falling back to raw bytes on error), hashes with
//     SHA-256 outside `l.mu`, and tracks call timestamps per `(SessionKey,
//     UpstreamName, ToolName, argHash)` over `LoopWindow` (default 10s). If at
//     least `LoopThreshold` (default 3) prior calls exist in the window, the
//     call is denied with [core.ErrCodeRateOrLoop] (-32014). Expired keys are
//     swept when `loops` reaches `maxLoopEntries` (8192), evicting the oldest
//     loop entry (preferring the current client's oldest entry before falling
//     back globally) if unexpired entries still reach the cap.
//
// When enabled, on non-error, non-cache-hit `tools/call` responses for
// `TIER_1_WRITE`+ calls with a non-empty trimmed `idempotency_key`,
// [Limiter.OnResponse] stores the marshaled [core.JSONRPCMessage] and
// canonical argument hash for `IdempotencyTTL` (default 60s), bounding `cache`
// at `maxCacheEntries` (2048) by sweeping expired entries and evicting the
// soonest-expiring entry (preferring the current client's entries before
// falling back globally) when full.
//
// # Concurrency and contributor notes
//
// [Limiter] is nil-safe and safe for concurrent use: `buckets`, `loops`, and
// `cache` are protected by a single `sync.Mutex` (canonicalization and JSON
// marshaling run lock-free), and `now` (`time.Now` by default) can be
// overridden in tests for deterministic clock control.
//
// Non-`tools/call`, nil calls, and disabled configs pass through
// [Limiter.OnRequest] with [core.ActionAllow]. [Limiter.OnResponse] always
// returns [core.ActionAllow].
package ratelimit
