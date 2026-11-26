---
type: component
title: Taint tracking, risk FSM and ONNX detector
description: Two-tier cross-turn taint tracking (Winnowing shingles, Base64/salami entity detection, Asymmetric MaxSim), Lethal Trifecta IFC gating, monotonic risk FSM, and Rust ONNX detector worker.
tags: [taint, ifc, lethal-trifecta, fsm, onnx, embeddings, prompt-injection, rust]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-34e1df5edf39d6a04c25e64d
    resource: repo://detector/src/main.rs
  - id: openwiki-source-d6955b245fb36c89fd7f42d2
    resource: repo://internal/detector/detector.go
  - id: openwiki-source-6443e885f1b860fca154bee2
    resource: repo://internal/detector/models.go
  - id: openwiki-source-16ae3e95928fe4ce96c46e00
    resource: repo://internal/session/state.go
  - id: openwiki-source-8a1a98d50558fc2de02ff4f1
    resource: repo://internal/taint/semantic.go
  - id: openwiki-source-c113f9ae29354e2a4e42d393
    resource: repo://internal/taint/shingle.go
  - id: openwiki-source-08ea4a2c333c52fa6543a01b
    resource: repo://internal/taint/store.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Taint tracking, risk FSM and ONNX detector

Outpost stops multi-turn confused-deputy exfiltration and indirect prompt injection across three cooperating packages: `internal/taint` (`Store`), `internal/session` (`Manager`), and `internal/detector` (`Service` backed by the optional Rust ONNX binary `detector/src/main.rs`).

## 1. Two-tier cross-turn taint tracking (`internal/taint`)

[`taint.Store`](../../internal/taint/store.go#L50-L285) fingerprints confidential data entering via `OnResponse` and blocks leakage on any subsequent outbound `ExfilSink` or `TIER_1_WRITE`+ call in `OnRequest` using `call.SessionKey()`.

### Response ingestion (`OnResponse`)

For successful JSON responses ([`store.go#L213-L285`](../../internal/taint/store.go#L213-L285)), `Store`:
1. Computes effective sensitivity `max(UpstreamSensitivity, DynamicSensitivity)` (so DLP redactions automatically elevate a source to `SECRET`).
2. Extracts prose via [`ExtractJSONText`](../../internal/taint/store.go#L304-L336) and strips `[REDACTED:...]` placeholders ([`StripRedactedPlaceholders`](../../internal/taint/shingle.go#L20-L22)).
3. Extracts structured literals via [`ExtractEntities`](../../internal/taint/shingle.go#L149-L180) (token prefixes like `sk-`/`ghp_`/`AKIA`/`canary_`, secret/password/key=value assignments, emails, RFC1918 IPs with compacted length `>= 10`) up to `maxEntitiesPerSession = 512`, caching normalized, compacted, Base64, and raw Base64URL forms.
4. When `effSens >= CONFIDENTIAL`, extracts Winnowed FNV-1a 64-bit fingerprints over 5-word windows (`w=4`) and 24-character windows (`step=4`, `w=4`) up to `maxShinglesPerSession = 4096` ([`ExtractShingles`](../../internal/taint/shingle.go#L65-L146)).
5. If an embedder is attached and healthy, splits confidential prose into `<=36`-word sentence clauses (capped at `maxClausesPerCall = 64`, [`SplitClauses`](../../internal/taint/semantic.go#L16-L50)) and appends embeddings into a bounded `maxSemanticVectors = 256` FIFO ring.

### Request blocking (`OnRequest`)

[`Store.OnRequest`](../../internal/taint/store.go#L102-L211) runs on `ExfilSink` or `TIER_1_WRITE`+ calls and denies with `core.ErrCodeTaintExfil` (`-32012`) across three stages:
- **Deterministic entity, encoding & cumulative Salami detection ([`store.go#L136-L173`](../../internal/taint/store.go#L136-L173)):** Appends outbound leaves into bounded `64 KiB` per-upstream `sinkStream` (`NormalizeText` — lowercased, fullwidth-folded, whitespace-collapsed) and `compactSink` (`CompactStream` — whitespace/`-`/`_` removed) buffers to catch split character-by-character ("salami") leaks across turns, alongside per-variant Base64/Base64URL matches.
- **Winnowed shingle containment ([`store.go#L175-L199`](../../internal/taint/store.go#L175-L199)):** Emits all stride-1 query shingles ([`ExtractQueryShingles`](../../internal/taint/shingle.go#L99-L117)) across unwrapped argument variants; denies at `>= 2` matches (or `>= 1` match tagged `SECRET`).
- **Tier-2 Asymmetric MaxSim ([`store.go#L205-L208`](../../internal/taint/store.go#L205-L208), [`semantic.go#L52-L127`](../../internal/taint/semantic.go#L52-L127)):** On `ExfilSink` calls when clause embeddings exist, embeds outbound query clauses and computes $\max_{q,d} \cos(q, d)$ (`AsymmetricMaxSim`)—blocking paraphrased leaks at `>= semantic_block_threshold` (default `0.88`) and suspending for HITL review at `>= semantic_suspend_threshold` (default `0.80`).

Idle taint sessions expire after `defaultSessionIdleTTL = 30m` or immediately via `outpost session reset` (`ResetSession`).

## 2. Lethal Trifecta IFC Lattice & Monotonic Risk FSM (`internal/session`)

[`session.Manager`](../../internal/session/state.go#L65-L332) maintains a monotonic security posture per session (never decaying over wall-clock time; cleared only on `30m` idle eviction or operator `Reset`, which cascades to `taintStore.ResetSession`):

- **State thresholds ([`state.go#L53-L62`](../../internal/session/state.go#L53-L62)):** `CLEAN` (`< 30`), `ELEVATED` (`>= 30`, `< 70`), and `QUARANTINE` (`>= 70`, capped at `100.0`).
- **Monotonic risk updates (`OnResponse`, [`state.go#L163-L259`](../../internal/session/state.go#L163-L259)):**
  - Tracks `maxSensitivityRead` (`PUBLIC` -> `INTERNAL` -> `CONFIDENTIAL` -> `SECRET`) and latches `untrustedInputIngested` when `UpstreamTrust == UNTRUSTED` or classifier score `>= 0.30`.
  - Maintains a sliding concatenation of the last `4` (`<= 2048`-byte) untrusted/semi-trusted responses (`recentUntrustedChunks`) to detect multi-turn split prompt injections.
  - Accumulates saturating injection risk (`100*(1 - (1 - r/100)*(1 - w*score))` with `w=0.85` at `>= 0.50` or `w=0.35` at `>= 0.25`), plus fixed jumps `+20` when response sanitization stripped hidden Unicode/ANSI (`sanitized_count > 0`) and `+25` on `lying_hint == "true"`.
- **Capability gates (`OnRequest`, [`state.go#L87-L161`](../../internal/session/state.go#L87-L161)):**
  1. `RiskQuarantine`: revokes all `ExfilSink` and `TIER_1_WRITE`+ calls (`ActionDeny`, `-32001`).
  2. **Lethal Trifecta:** when `untrustedInputIngested && maxSensitivityRead >= CONFIDENTIAL`, escalates any `ExfilSink` or `TIER_2_EXEC`+ call to `ActionSuspend` (`RequiresOTP` if `TIER_3_DESTRUCTIVE`).
  3. **Outbound sink budget:** escalates to `ActionSuspend` once `postUntrustedSinkCalls` exceeds `post_untrusted_sink_call_budget` (default `5`).
  4. `RiskElevated`: escalates any `ExfilSink` or `TIER_1_WRITE`+ call to `ActionSuspend`.

## 3. Injection Scorer & Rust ONNX Worker (`internal/detector`, `detector/src/main.rs`)

[`detector.Service`](../../internal/detector/detector.go#L99-L374) combines an always-on sub-millisecond heuristic scanner ([`HeuristicScore`](../../internal/detector/detector.go#L59-L75), capped at `0.96`) with an optional spawned Rust ONNX Runtime subprocess (`outpost-detector`) communicating over stdio NDJSON:

- **Worker supervision & deadlock-safe RPC ([`detector.go#L133-L202`](../../internal/detector/detector.go#L133-L202), [`#L278-L366`](../../internal/detector/detector.go#L278-L366)):** Launches worker in its own process group (`Setpgid: true`), probes with a `5s` startup timeout, enforces a `150ms` per-RPC deadline (`workerCallTimeout`) serialized cleanly under `ioMu` (separate from state `mu`), and kills the process group (`-pid`, `SIGKILL`) on timeout without deadlocking.
- **Fail modes ([`detector.go#L122-L130`](../../internal/detector/detector.go#L122-L130), [`#L228-L238`](../../internal/detector/detector.go#L228-L238)):** When `detector.enabled` is true but the worker fails to launch or becomes unavailable, `fail_mode: "closed"` refuses daemon boot; `"escalate"` raises minimum score to `0.40` (immediately tripping `ELEVATED` + HITL); `"open"` falls back to heuristic-only scoring.
- **Model registry & SHA-256 verification ([`models.go#L51-L352`](../../internal/detector/models.go#L51-L352)):** Pins `prompt-injection-guard-small` and `prompt-injection-guard-base` (`fp32`/`int8`) by HuggingFace commit revision and exact SHA-256 + byte size; `outpost models pull` downloads atomically to `os.UserCacheDir()/outpost/models`.
- **Rust ONNX Runtime (`detector/src/main.rs`):** Implements `probe`, `classify` (sliding token windows capped at `MAX_WINDOWS = 256`, default `2048`/`512` overlap, batch size `4`, max-pooled softmax probability), `embed` (truncated to `MAX_EMBED_TOKENS = 512`, attention-masked mean pooling + L2 normalization via [`mean_pool_and_normalize`](../../detector/src/main.rs#L540-L565)), and `shutdown` ([`handle_request`](../../detector/src/main.rs#L288-L360)).

## See also

- [Argument inspection, rate limits and DLP](inspection-and-dlp.md) — raises `DynamicSensitivity` to `SECRET` when DLP matches.
- [HITL approvals and TOTP](hitl-approvals.md) — handles `ActionSuspend` escalations from Lethal Trifecta / Elevated FSM.
- [Control plane](control-plane.md) — `GET /v1/sessions` and `POST /v1/sessions/{id}/reset`.
