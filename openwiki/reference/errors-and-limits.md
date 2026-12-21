---
type: reference
title: Errors and limits
description: JSON-RPC error code table, HTTP status matrix across ingress/control/UI surfaces, decision actions, and the key numeric bounds.
tags: [reference, errors, limits, jsonrpc]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-0594ae366e5d177c2843cc09
    resource: repo://internal/control/doc.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-8c0fd0c7ec2e3c6d52a67a30
    resource: repo://internal/ui/handlers.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Errors and limits

## JSON-RPC 2.0 codes (`POST /mcp` results and errors arrive as HTTP 200 JSON-RPC objects)

Defined in `internal/core/types.go`. Upstream-originated JSON-RPC errors that pass the response pipeline are forwarded with the caller's `id` restored.

| Code | Constant | Meaning / typical trigger |
|---|---|---|
| `-32700` | `ErrCodeParse` | Body read failure or malformed/non-object JSON |
| `-32600` | `ErrCodeInvalidRequest` | Batch arrays, wrong `jsonrpc` version, invalid/fractional `id`, empty method, `Mcp-Method` mismatch, missing/conflicting `Mcp-Session-Id`, oversized body |
| `-32601` | `ErrCodeMethodNotFound` | Unsupported MCP method (only `initialize`, `ping`, `tools/list`, `tools/call` + two broadcast notifications) |
| `-32602` | `ErrCodeInvalidParams` | Missing tool name, missing `<upstream>__<tool>` separator, or idempotency key reused with different arguments |
| `-32603` | `ErrCodeInternal` | Unexpected internal gateway error |
| `-32001` | `ErrCodeAuthOrPolicy` | Bad/missing bearer context, policy deny or `max_tier` violation, QUARANTINE session capability revocation |
| `-32002` | `ErrCodeUpstreamUnavailable` | Supervisor could not provide a healthy transport |
| `-32003` | `ErrCodeUpstreamExec` | Transport failure or upstream HTTP non-2xx (body capped) |
| `-32004` | `ErrCodeResponseBlocked` | Response exceeded `dlp.max_response_bytes` (default 512 KiB) |
| `-32010` | `ErrCodeTOFURugPull` | Tool definition mutated vs TOFU pin, or quarantined at pin time |
| `-32011` | `ErrCodeArgInspection` | Unsafe argument after recursive unwrapping (traversal, SSRF/metadata, SQL, shell, NUL) |
| `-32012` | `ErrCodeTaintExfil` | Cross-turn taint match reaching an exfil/write sink; also DLP request-side secret blocks |
| `-32013` | `ErrCodeHITLRejected` | Approval denied, timed out (default 120 s), caller disconnected, invalid/replayed TOTP, or no gate |
| `-32014` | `ErrCodeRateOrLoop` | Token bucket exhausted, or identical-argument loop breaker tripped |
| `-32015` | `ErrCodeBidirectional` | Unsolicited upstream-initiated RPC (sampling/elicitation/…) rejected |

## Pipeline decision actions

`ALLOW` · `DENY` (short-circuits the forward pass; fail-closed on the reverse pass) · `SUSPEND` (latched across remaining validators — a later `DENY` overrides — then resolved by HITL) · `MUTATE` (stage rewrote the payload, e.g. sanitizer/DLP redaction). Unknown actions are treated as `DENY`.

## HTTP status matrix

**MCP ingress:** `200` JSON-RPC result/error · `202` notification · `400` strict-parse/session problems · `401` bad/duplicate bearer (`WWW-Authenticate: Bearer realm="outpost"`) · `403` Host/Origin rejection or quarantined client `initialize` · `404` session bound to another client · `405` on `GET /mcp` · `413` body over `max_body_bytes` · `429` `initialize` rate limit or session-cap exhaustion (`-32014`) · `500` handler/dispatch error.

**Control plane (/v1):** `200` ok · `400` invalid params or rejected upstream/TOFU/approval action · `404` unknown session · `413` JSON body over 64 KiB · `500` reload/controller failure · `503` sessions unavailable.

**Web UI (/api):** auth/CSRF failures `401`/`403`, validation `400`/`422`, unavailable subsystems `503`, internal `500` — all as JSON `{"error": …}` via the shared writer. Unknown `/api/*` paths return the API 404 handler, never the SPA.

**CLI exit codes:** `0` success; `1` with `error: …` (human) or `{"error": …}` (`--json`). `doctor`/`audit verify` emit their single JSON report then exit `1` on failure.

## Key numeric bounds

| Bound | Default/value | Where |
|---|---|---|
| MCP request body | 4 MiB (`server.max_body_bytes`) | ingress |
| Response size cap | 512 KiB (`dlp.max_response_bytes`) | DLP `-32004` |
| Upstream call timeout | 45 s (+1 session re-init retry) | multiplexer |
| Session idle TTL | 30 min (ingress sessions, risk FSM, taint) | ingress/session/taint |
| Rate limit | 20 req/s, burst 40 per (client, upstream, tool); loop 3×/10 s; idempotency TTL 60 s | ratelimit |
| HITL | 120 s timeout, 256 pending cap, args truncated 1024 B in views | hitl |
| Taint | ≥0.80 suspend / ≥0.88 deny (semantic); 1024 sessions, 512 entities, 4096 shingles/session | taint |
| Session risk | ELEVATED ≥30, QUARANTINE ≥70 | session |
| Audit tail | 256-event queue, 4 MiB line cap, last-100 ring preload | audit |
| Control plane | 64 KiB POST cap, 10 s/60 s client timeouts | control |
| UI auth | bootstrap 5 min/max 64, session 12 h sliding idle | ui |
| Vault secret value | ≤ 1 MiB | admin/cli |
| Argument unwrapping | depth 16, 1024 leaves, 2 decode passes, 64 KiB variants | inspector |
| Schema compile walk | depth 12 | compiler |
| Supervisor backoff | 500 ms ×2ⁿ capped 10 s; 5 restarts/1m default | supervisor |
| Frame size (stdio & HTTP transports) | 10 MiB | transport |
