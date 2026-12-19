---
type: architecture
title: Request lifecycle
description: End-to-end flow of tools/list and tools/call through discovery, the onion security pipeline, HITL suspension, and upstream dispatch.
tags: [architecture, request-lifecycle, pipeline, hitl]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-ced9e878f20b7bee2e112c76
    resource: repo://internal/discovery/doc.go
  - id: openwiki-source-8fd0fd608dc5f7869ae35b4a
    resource: repo://internal/interceptor/doc.go
  - id: openwiki-source-5077c4f3702f08ce3e7ac36d
    resource: repo://internal/multiplexer/doc.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Request lifecycle

Every tool call crosses the same gauntlet. Understanding this page explains almost every `-32xxx` error you will ever see: each code maps to a stage below (see [Errors and limits](../reference/errors-and-limits.md)).

```mermaid
flowchart LR
    Call["tools/call"] --> Fwd["Forward Pipeline (7 stages)"]
    Fwd -->|"DENY"| Deny["JSON-RPC Error (-32xxx)"]
    Fwd -->|"SUSPEND"| Gate["HITL Gate (+ TOTP if TIER_3)"]
    Gate -->|"reject / timeout"| Deny
    Gate -->|"approve"| Disp["Dispatch (45s timeout)"]
    Fwd -->|"ALLOW / MUTATE"| Disp
    Disp --> Up["Upstream MCP Server"]
    Up --> Rev["Reverse Pipeline (5 stages)"]
    Rev --> Resp["Scrubbed Response to Agent"]
```

## 1. Discovery first (`tools/list`)

Before a tool can be called it must be discovered, sanitized, risk-compiled, and pinned:

1. The multiplexer fans out to all configured upstreams in parallel and collects their `tools/list` results.
2. The discovery guard strips hidden Unicode/ANSI from names, descriptions, schemas, and annotations, then the compiler assigns a verified blast-radius tier (`TIER_0_READ`…`TIER_3_DESTRUCTIVE`), an `ExfilSink` flag, and a `lying_hint` when server annotations disagree with compiled facts.
3. TOFU verification pins the canonical tool definition (RFC 8785 JCS + HMAC-SHA256). Mutations quarantine the tool (`-32010`); quarantined tools are hidden from `tools/list`.
4. Per-client policy filtering hides tools the calling client may not use at all.
5. Results are namespaced as `<upstream>__<tool>` and returned sorted by name.

## 2. Forward pipeline (`tools/call`, before upstream contact)

Stages run in registration order — `rateLimit → policy → argInspector → taint → sessionFSM → dlpRedactor → sanitizer` — with strict verdict precedence:

- **`DENY` short-circuits immediately.** Nothing downstream runs and the upstream is never contacted.
- **`SUSPEND` latches.** `RequiresOTP` flags are OR-ed, the first non-zero error code and joined reasons are kept, and the remaining deterministic validators still run — a later `DENY` always overrides an interactive prompt.
- **`MUTATE`** records the mutating stage and continues.
- **Unknown actions fail closed** as `DENY` (`-32001`).

What each stage contributes: token-bucket rate limits, loop breaking, and idempotency replay (`-32014`); deny-by-default policy with `allow|ask|deny` and `max_tier` caps (`-32001`); recursive argument unwrapping against traversal/SSRF/SQL/shell injection (`-32011`); cross-turn taint matching (`-32012`); the session risk FSM and Lethal Trifecta gate; outbound secret blocking toward untrusted sinks; and (request-side no-op) sanitizer presence for pipeline symmetry.

## 3. HITL yield-and-resume

If the latched verdict is `SUSPEND` (an `ask` policy rule, Lethal Trifecta, elevated session, semantic-taint similarity, …), the multiplexer blocks in the HITL gate: the pending approval is scrubbed, audited as `SUSPEND`, optionally desktop-notified, and surfaced via `outpost approval ls` / the web UI. The operator's `allow`/`deny` — plus a replay-protected TOTP code for `TIER_3_DESTRUCTIVE` when required — resumes or rejects the call (`-32013` on reject/timeout/disconnect). See [Human oversight, audit, and preflight](../security/human-oversight-audit-and-preflight.md).

## 4. Dispatch

Validated calls are forwarded to the upstream with the unprefixed tool name and any pipeline-mutated arguments, under a **45-second timeout**. On `ErrSessionExpired` from a streamable-HTTP transport the multiplexer re-initializes the upstream session once and retries. Unsolicited upstream-initiated RPCs (sampling/elicitation) are never forwarded — they are rejected with `-32015`. Idempotency-cache hits for `TIER_1_WRITE`+ retries replay the stored response without re-calling the upstream.

## 5. Reverse pipeline (response path)

Responses traverse the stages in reverse — `sanitizer → dlpRedactor → sessionFSM → taint → rateLimit`:

1. Hidden Unicode/ANSI escapes are stripped before the LLM ever sees them.
2. DLP enforces the response-size ceiling (`-32004`) and redacts vault secrets, credential formats, and high-entropy strings.
3. The session FSM scores the payload for prompt injection and updates the monotonic risk state.
4. Taint extracts entities/shingles/embeddings for cross-turn tracking (only above sensitivity thresholds).
5. Rate limiting caches scrubbed responses for idempotent write retries.

Any `DENY` or unhandled action on the way back also fails closed. Denial/error reasons are scrubbed through the DLP reason scrubber before reaching either the audit log or the client, so error text cannot become a covert exfiltration channel.

## Tests

- `internal/interceptor/pipeline_test.go` — verdict precedence and suspend latching.
- `internal/multiplexer/multiplexer_test.go`, `test/e2e/pipeline_test.go` — end-to-end stage behavior.
- `test/e2e/discovery_tofu_test.go` — discovery → compile → pin → quarantine flow.
