// Package taint implements two-tier cross-turn Information Flow Control (IFC)
// exfiltration defense combining deterministic entity, Base64, Salami drip,
// and Winnowing shingle matching with optional Tier-2 clause-window Asymmetric
// MaxSim semantic similarity checks.
//
// # Architecture role
//
// [Store] implements `core.Interceptor` inside `interceptor.Pipeline` and
// coordinates with surrounding security and session stages:
//   - `internal/daemon`: constructs [Store] via [NewStore], attaches
//     `detector.Service` as [SemanticEmbedder] via [Store.SetEmbedder], registers
//     [Store.ResetSession] as the reset callback on `session.Manager`, and wires
//     [Store] into the onion pipeline:
//   - Request pass (forward): `rateLimit -> policy -> argInspector -> taint -> sessionFSM`
//   - Response pass (reverse): `sanitizer -> dlpRedactor -> sessionFSM -> taint -> rateLimit`
//   - `internal/inspector`: [Store.OnRequest] calls [inspector.UnwrapArguments]
//     to extract raw and recursively decoded argument variants (URL, Base64,
//     Hex, HTML entities, nested JSON) before matching.
//   - `internal/session`: reuses [ExtractJSONText] to flatten MCP JSON-RPC
//     results into readable prose.
//   - `internal/config` & `internal/core`: reads [config.TaintConfig]
//     (`Enabled`, `SemanticSuspendThreshold`, `SemanticBlockThreshold`) per
//     call via `getConfig()` and returns [core.Decision] ([core.ActionAllow],
//     [core.ActionSuspend], or [core.ActionDeny] with [core.ErrCodeTaintExfil]
//     `-32012`).
//
// # Two-tier detection pipeline
//
// Ingestion ([Store.OnResponse]): extracts text via [ExtractJSONText] (skipping
// error or empty responses), strips DLP `[REDACTED:...]` placeholders so
// redaction markers do not pollute fingerprints, extracts structured secrets
// via [ExtractEntities], and—when effective sensitivity (`max(UpstreamSensitivity,
// DynamicSensitivity)`) is at least [core.SensitivityConfidential]—ingests
// Winnowing shingles ([ExtractShingles], 5-word and stride-4 24-byte windows
// with window `w=4`) and optional Tier-2 clause embeddings ([SplitClauses]).
//
// Egress ([Store.OnRequest]): evaluates `tools/call` requests whenever
// `call.ExfilSink` is true or `call.CompiledTier >= core.Tier1Write`:
//  1. Tier-1 entities, Base64, and Salami buffers (`< 1 ms`): matches
//     normalized, separator-stripped compact (`>= 10` chars), and Base64
//     variants of tracked entities against both individual argument variants
//     and per-upstream cumulative Salami drip buffers (`64 KiB` bounded).
//  2. Tier-1 Winnowing shingle containment: blocks on `>= 2` matching
//     fingerprints, or `>= 1` fingerprint sourced from [core.SensitivitySecret].
//  3. Tier-2 clause-window [AsymmetricMaxSim]: runs only on `ExfilSink` calls
//     when [SemanticEmbedder] is configured and healthy; cosine similarity
//     `>= 0.88` returns [core.ActionDeny] and `>= 0.80` returns
//     [core.ActionSuspend] for HITL operator approval.
//
// # Bounds, concurrency, and contributor notes
//
// Per-session state is bounded at 512 entities, 4096 shingles, 64 KiB per
// upstream Salami buffer (`sinkStream`, `compactSink`), 256 semantic vectors
// (FIFO eviction), and a 30-minute idle session TTL.
//
// [Store] guards `sessions` and `embedder` with a `sync.Mutex` while running
// [SemanticEmbedder.EmbedClauses] calls lock-free.
package taint
