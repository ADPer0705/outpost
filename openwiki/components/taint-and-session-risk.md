---
type: component
title: Taint Tracking, Risk FSM and ONNX Detector
description: Two-tier cross-turn taint tracking (Winnowing shingles, Base64/salami entity detection, Asymmetric MaxSim), Lethal Trifecta IFC gating, monotonic risk FSM, and Rust ONNX detector worker.
tags: [taint, ifc, lethal-trifecta, fsm, onnx, embeddings, prompt-injection, rust]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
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
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Taint Tracking, Risk FSM and ONNX Detector

Outpost stops multi-turn confused-deputy exfiltration and indirect prompt injection across three cooperating packages: `internal/taint` (`Store`), `internal/session` (`Manager`), and `internal/detector` (`Service` backed by the optional Rust ONNX binary `detector/src/main.rs`).

## 1. Two-tier cross-turn taint tracking (`internal/taint`)

[`taint.Store`](../../internal/taint/store.go#L68-L610) fingerprints confidential data entering via `OnResponse` and blocks leakage on any subsequent outbound `ExfilSink` or `TIER_1_WRITE`+ call in `OnRequest` using `call.SessionKey()`.

### Response ingestion (`OnResponse`)

For successful JSON responses ([`store.go#L418-L610`](../../internal/taint/store.go#L418-L610)), `Store`:
1. Computes effective sensitivity `max(UpstreamSensitivity, DynamicSensitivity)` (so DLP redactions automatically elevate a source to `SECRET`).
2. Extracts prose via [`ExtractJSONText`](../../internal/taint/shingle.go#L1-L211) and strips `[REDACTED:...]` placeholders (`StripRedactedPlaceholders`).
3. Extracts structured literals via `ExtractEntities` (token prefixes like `sk-`/`ghp_`/`AKIA`/`canary_`, secret/password/key=value assignments, emails, RFC1918 IPs with compacted length `>= 10`) up to `maxEntitiesPerSession = 512`, caching normalized, compacted, Base64, and raw Base64URL forms.
4. When `effSens >= CONFIDENTIAL`, extracts Winnowed FNV-1a 64-bit fingerprints over 5-word windows (`w=4`) and 24-character windows (`step=4`, `w=4`) up to `maxShinglesPerSession = 4096` (`ExtractShingles`).
5. If an embedder is attached and healthy, splits confidential prose into `<=36`-word sentence clauses (capped at `maxClausesPerCall = 64`, [`SplitClauses`](../../internal/taint/semantic.go#L1-L148)) and appends embeddings into a bounded `maxSemanticVectors = 256` FIFO ring.

### Request blocking (`OnRequest`) & `CommitRequest`

[`Store.OnRequest`](../../internal/taint/store.go#L226-L363) runs on `ExfilSink` or `TIER_1_WRITE`+ calls and denies with `core.ErrCodeTaintExfil` (`-32012`) across three stages:
- **Deterministic entity, encoding & cumulative Salami detection:** Evaluates candidate increments against bounded `64 KiB` per-upstream `sinkStream` (`NormalizeText`) and `compactSink` (`CompactStream`) buffers without mutating state until [`CommitRequest`](../../internal/taint/store.go#L364-L416) runs after all request checks and any HITL approval succeed—catching split character-by-character ("salami") leaks without letting denied attempts poison later benign calls.
- **Winnowed shingle containment:** Emits all stride-1 query shingles (`ExtractQueryShingles`) across unwrapped argument variants; denies at `>= 2` matches (or `>= 1` match tagged `SECRET`).
- **Tier-2 Asymmetric MaxSim ([`semantic.go#L1-L148`](../../internal/taint/semantic.go#L1-L148)):** On `ExfilSink` calls when clause embeddings exist, embeds outbound query clauses and computes $\max_{q,d} \cos(q, d)$ (`AsymmetricMaxSim`)—blocking paraphrased leaks at `>= semantic_block_threshold` (default `0.88`) and suspending for HITL review at `>= semantic_suspend_threshold` (default `0.80`).

Idle taint sessions expire after `defaultSessionIdleTTL = 30m` or immediately via `outpost session reset` (`ResetSession`).

## 2. Lethal Trifecta IFC Lattice & Monotonic Risk FSM (`internal/session`)

[`session.Manager`](../../internal/session/state.go#L83-L575) maintains a monotonic security posture per session (never decaying over wall-clock time; cleared only on `30m` idle eviction or operator `Reset`, which cascades to `taintStore.ResetSession`):

- **State thresholds ([`state.go#L66-L75`](../../internal/session/state.go#L66-L75)):** `CLEAN` (`< 30`), `ELEVATED` (`>= 30`, `< 70`), and `QUARANTINE` (`>= 70`, capped at `100.0`).
- **Monotonic risk updates (`OnResponse`, [`state.go#L254-L378`](../../internal/session/state.go#L254-L378)):**
  - Tracks `maxSensitivityRead` (`PUBLIC` -> `INTERNAL` -> `CONFIDENTIAL` -> `SECRET`) and latches `untrustedInputIngested` when `UpstreamTrust == UNTRUSTED` or classifier score `>= 0.30`.
  - Maintains a sliding concatenation of the last `4` (`<= 2048`-byte) untrusted/semi-trusted responses (`recentUntrustedChunks`) to detect multi-turn split prompt injections.
  - Accumulates saturating injection risk (`100*(1 - (1 - r/100)*(1 - w*score))` with `w=0.85` at `>= 0.50` or `w=0.35` at `>= 0.25`), plus fixed jumps `+20` when response sanitization stripped hidden Unicode/ANSI (`sanitized_count > 0`) and `+25` on `lying_hint == "true"`.
- **Capability gates (`OnRequest`, [`state.go#L129-L239`](../../internal/session/state.go#L129-L239)):**
  1. `RiskQuarantine`: revokes all `ExfilSink` and `TIER_1_WRITE`+ calls (`ActionDeny`, `-32001`), and `HasQuarantinedClient` blocks new `initialize` sessions for that client until `outpost session reset`.
  2. **Lethal Trifecta:** when `untrustedInputIngested && maxSensitivityRead >= CONFIDENTIAL`, escalates any `ExfilSink` or `TIER_2_EXEC`+ call to `ActionSuspend` (`RequiresOTP` if `TIER_3_DESTRUCTIVE`).
  3. **Outbound sink budget:** escalates to `ActionSuspend` once `postUntrustedSinkCalls` (incremented on `CommitRequest`) exceeds `post_untrusted_sink_call_budget` (default `5`).
  4. `RiskElevated`: escalates any `ExfilSink` or `TIER_1_WRITE`+ call to `ActionSuspend`.

## 3. Injection Scorer & Rust ONNX Worker (`internal/detector`, `detector/src/main.rs`)

[`detector.Service`](../../internal/detector/detector.go#L175-L1078) combines an always-on sub-millisecond heuristic scanner (`HeuristicScore`, capped at `0.96`) with an optional spawned Rust ONNX Runtime subprocess (`outpost-detector`) communicating over stdio NDJSON:

- **Worker supervision & deadlock-safe RPC ([`detector.go#L703-L1078`](../../internal/detector/detector.go#L703-L1078)):** Launches worker in its own process group (`Setpgid: true`), probes with a `5s` startup timeout (`workerProbeTimeout`), bounds runtime `"classify"`/`"embed"` stdio IPC by `lifeCtx` and `workerCallTimeout` (`5s`) serialized under `ioMu` (separate from state `mu`), and kills the process group (`-pid`, `SIGKILL`) on timeout without deadlocking. Unexpected runtime failures trigger bounded exponential-backoff respawn (`1s`..`30s`, max 5 consecutive failures, 5 per 60s).
- **Fail modes ([`detector.go#L65-L70`](../../internal/detector/detector.go#L65-L70), [`#L558-L648`](../../internal/detector/detector.go#L558-L648)):** When `detector.enabled` is true but the worker fails to launch or becomes unavailable, `fail_mode: "closed"` refuses daemon boot and returns errors at runtime (applying the `0.50` floor); `"escalate"` (and default `""`) raises minimum score to `0.50` (pushing clean sessions into `ELEVATED` + HITL); `"open"` falls back to heuristic-only scoring.
- **Model registry & SHA-256 verification ([`models.go#L90-L601`](../../internal/detector/models.go#L90-L601)):** Pins `prompt-injection-guard-small` and `prompt-injection-guard-base` (`fp32`/`int8`) by HuggingFace commit revision and exact SHA-256 + byte size; `outpost models pull` downloads atomically to `os.UserCacheDir()/outpost/models`.
- **Rust ONNX Runtime (`detector/src/main.rs`):** Implements `probe`, `classify` (sliding token windows capped at `MAX_WINDOWS = 256`, default `2048`/`512` overlap, batch size `4`, max-pooled softmax probability), `embed` (truncated to `MAX_EMBED_TOKENS = 512`, attention-masked mean pooling + L2 normalization), and `shutdown` ([`detector/src/main.rs`](../../detector/src/main.rs)).

## See also

- [Argument inspection, rate limits and DLP](inspection-and-dlp.md) — raises `DynamicSensitivity` to `SECRET` when DLP matches.
- [HITL approvals and TOTP](hitl-approvals.md) — handles `ActionSuspend` escalations from Lethal Trifecta / Elevated FSM.
- [Control plane](control-plane.md) — `GET /v1/sessions` and `POST /v1/sessions/{id}/reset`.
