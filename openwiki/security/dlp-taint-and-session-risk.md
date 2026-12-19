---
type: security
title: DLP, taint, and session risk
description: Outbound DLP redaction, cross-turn taint tracking (entities, Salami, Winnowing, semantic MaxSim), the session risk FSM, and the in-process detector.
tags: [security, dlp, taint, ifc, detector]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-d6955b245fb36c89fd7f42d2
    resource: repo://internal/detector/detector.go
  - id: openwiki-source-2cd8b3df87cf1621c867d8d6
    resource: repo://internal/detector/doc.go
  - id: openwiki-source-423183bc9d7f5656e8b78837
    resource: repo://internal/dlp/doc.go
  - id: openwiki-source-2a54776da7eed685839482f1
    resource: repo://internal/session/doc.go
  - id: openwiki-source-eed24f57a4c29b4e7d056d53
    resource: repo://internal/taint/doc.go
  - id: openwiki-source-8a1a98d50558fc2de02ff4f1
    resource: repo://internal/taint/semantic.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# DLP, taint, and session risk

These three stages share one goal: sensitive data that entered a session through a tool response must not leave through a later tool call, and untrusted text must not quietly steer the agent. DLP inspects single payloads; taint remembers across turns; the session FSM decides how much suspicion that history deserves. Errors: `-32004` (response blocked), `-32012` (taint exfiltration / DLP request block).

## DLP (`security.dlp`)

Config: `enabled` (default true), `max_response_bytes` (default 512 KiB), `entropy_threshold` (default 4.5 bits/char). The vault snapshot used for matching reloads live; everything else reads config per call.

**Request side:** toward untrusted upstreams or `ExfilSink` tools, unwrapped arguments are checked for vault secrets, Outpost `op_live_` tokens, and PEM private keys — a hit denies with `-32012` *before* the upstream is contacted.

**Response side**, in order:

1. **Size ceiling** — result+error payload over `max_response_bytes` denies with `-32004`.
2. **Vault Aho-Corasick** — every vault secret ≥6 bytes is matched in plaintext, all four Base64 encodings, URL-escaped, and (≥12 bytes) lower/upper hex forms; overlaps resolve earliest-start/longest-span. Replaced with `[REDACTED:vault:<key>]`.
3. **Frozen credential formats** — PEM keys, AWS/GitHub/Slack/Google keys, JWTs, `op_live_` tokens, URI secrets → `[REDACTED:<kind>]` (existing `[REDACTED:…]` placeholders are preserved).
4. **Base64 leaf scrubbing** — printable Base64 blobs (32 B–64 KiB) are decoded once, scanned at any byte alignment, and re-encoded if redacted, so secrets cannot hide behind non-aligned offsets.
5. **High-entropy tokens** — ≥24-char, multi-class tokens over the Shannon threshold → `[REDACTED:high_entropy]` (UUIDs, pure hex, URLs/paths tokenized on structure).

The same redactor scrubs **reason strings** (HITL, multiplexer denials, audit reasons), closing the error-text exfiltration channel. High-entropy *unknown* strings are redacted on responses but not blocked on the request side (false-positive control).

## Taint (`security.taint`, `-32012`)

Config: `enabled` (true), `semantic_suspend_threshold` (0.80), `semantic_block_threshold` (0.88), `post_untrusted_sink_call_budget` (5).

**Ingestion (response side):** response text is flattened, redaction placeholders stripped, structured secrets extracted as entities, and — at effective sensitivity ≥ `CONFIDENTIAL` — Winnowing shingles (5-word/stride-4, `w=4`) and clause embeddings are stored. Bounds: 1024 sessions, 512 entities/session, 4096 shingles/session, 30-min idle TTL.

**Egress (request side):** for `ExfilSink` calls or compiled tier ≥ `TIER_1_WRITE`, unwrapped argument variants are checked against:

1. **Tier-1 entities/Base64/Salami** (<1 ms class): normalized, compact, and unpadded-Base64 entity forms, plus per-upstream cumulative Salami drip buffers (64 KiB) so chunked exfiltration reassembles. Buffers commit only after all checks *and* any HITL approval pass — denied attempts never poison later benign calls.
2. **Winnowing containment:** ≥2 matching shingles, or ≥1 from `SECRET` material, blocks.
3. **Tier-2 semantic MaxSim:** clause-window asymmetric cosine similarity against stored confidential clauses (only on `ExfilSink`, only with a healthy embedder, ≤64 clauses deduped): **≥0.88 deny, ≥0.80 suspend** for approval. This catches paraphrased exfiltration that exact matching misses.

## Session risk FSM + Lethal Trifecta gate

Keyed per `(client, session)`; risk is **monotonic** (never decays; clears on operator reset — which also resets taint — or 30-min idle):

```mermaid
stateDiagram-v2
    [*] --> CLEAN
    CLEAN --> ELEVATED: risk >= 30
    ELEVATED --> QUARANTINE: risk >= 70
    CLEAN --> QUARANTINE: single bump >= 70
    ELEVATED --> CLEAN: operator reset or 30m idle
    QUARANTINE --> CLEAN: operator reset or 30m idle
```

- `CLEAN` (score <30): normal, subject to the Trifecta boolean gate and the post-untrusted sink budget.
- `ELEVATED` (30–69): any `ExfilSink` or `TIER_1_WRITE`+ call suspends for HITL.
- `QUARANTINE` (≥70): those capabilities are denied (`-32001`).

Scores accumulate from prompt-injection classification of responses and error payloads (sliding window of ≤4 chunks × 2048 B), high-water sensitivity latched from upstream labels, sanitized-character counts, lying-hint hits, and untrusted-input ingestion.

## Detector (`security.detector`)

In-process pure-Go service; no sidecar. **Layer 1 heuristic** always runs (<0.1 ms class): obfuscation normalization (fullwidth/zero-width/spaced letters), hidden-surface checks (HTML comments, link titles, inline Base64), delimiter breakouts, markdown-image beacons, attack phrases. **Layer 2 Model2Vec** `potion-base-8M` (256-dim, 4–28-word clauses) scores contrastively against attack/benign prototypes when weights are loaded (`outpost model pull`, SHA-256-pinned); final score is `max(heuristic, semantic)`.

`fail_mode` when enabled-but-unavailable: `escalate` (default) and `closed` floor scores at 0.50 (→ ELEVATED; `closed` also errors and aborts service construction), `open` falls back to heuristics only. The same service supplies taint's clause embedder; when unhealthy, Tier-2 simply does not run (Tier-1 still protects).
