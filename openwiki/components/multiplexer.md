---
type: component
title: Multiplexer
description: JSON-RPC gateway router, upstream__tool namespacing, discovery/TOFU and HITL security hooks, concurrent session ID remapping, unsolicited server-RPC isolation, and audit emission.
tags: [multiplexer, jsonrpc, routing, namespacing, sessions, security-hooks]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:24:39.763Z
sources:
  - id: openwiki-source-66a646f8ebad359251bd701d
    resource: repo://internal/multiplexer/multiplexer_test.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Multiplexer

`internal/multiplexer` sits between authenticated HTTP ingress and managed upstream transports. It handles protocol lifecycle methods locally, multiplexes `tools/list` and `tools/call` across heterogeneous upstreams with `<upstream>__<tool>` namespacing, enforces pre/post-execution interceptors and discovery/HITL hooks, isolates unsolicited upstream requests, and feeds the audit stream.

## Method dispatch

[`HandleMessage`](../../internal/multiplexer/multiplexer.go#L228-L269) accepts raw JSON-RPC 2.0 payloads:
- Rejects non-`"2.0"` messages with `-32600`.
- Forwards only `notifications/roots/list_changed` and `notifications/progress` notifications via `supervisor.BroadcastNotification` (ignoring other notifications) and returns `nil, nil` (signaling HTTP `202 Accepted` at ingress).
- Responds locally to `initialize` (`protocolVersion: "2024-11-05"`, `capabilities.tools.listChanged: false`, `serverInfo.version: m.version`) and `ping` (`{}`).
- Routes `tools/list` and `tools/call` concurrently to upstream servers; returns `-32601` (`method not supported by gateway`) for unsupported methods.

## `tools/list` discovery, compilation, and filtering

[`syncUpstreamTools`](../../internal/multiplexer/multiplexer.go#L287-L334) queries each upstream (`30s` timeout), updates supervisor tool counts, and passes discovered tools through [`ToolGuard.InspectDiscoveredTools`](../../internal/multiplexer/multiplexer.go#L63-L70). [`MCPTool`](../../internal/multiplexer/multiplexer.go#L36-L41) preserves `name`, `description`, `inputSchema`, and `annotations` (scrubbed of hidden Unicode/ANSI characters), omitting unsupported extra fields such as `outputSchema`. Any tool flagged quarantined by TOFU emits a `DENY` audit record under `ClientID: "gateway"`.

[`handleToolsList`](../../internal/multiplexer/multiplexer.go#L336-L383) drops quarantined entries, checks [`interceptor.EvaluatePolicyWithTier`](../components/authorization.md) against the compiler's `meta.Tier`, namespaces surviving tools as `<upstream>__<tool>`, and silently skips unhealthy upstreams.

## `tools/call` execution & hook orchestration

[`handleToolsCall`](../../internal/multiplexer/multiplexer.go#L385-L561) enforces a strict order on every tool invocation:

1. **Tool name & lattice metadata ([`multiplexer.go#L386-L434`](../../internal/multiplexer/multiplexer.go#L386-L434)):** Requires `<upstream>__<tool>` (`-32602` otherwise), extracts `RequestMeta` (`TraceID`, `SpanID`, `TraceParent`, `SessionID`, `IdempotencyKey`), and resolves upstream integrity/confidentiality labels via [`resolveUpstreamLattice`](../../internal/multiplexer/multiplexer.go#L563-L574) (unconfigured `Trust` defaults to `UNTRUSTED` for `streamable_http`, `!sandbox.enabled`, or `sandbox.network: true`, and `TRUSTED` for isolated stdio).
2. **Cold-start TOFU & tier lookup ([`multiplexer.go#L439-L475`](../../internal/multiplexer/multiplexer.go#L439-L475)):** Calls `toolGuard.LookupTool`, serializing an initial `syncUpstreamTools` under `upstreamSyncLock(upstreamName)` if a direct `tools/call` arrives before `tools/list`. Quarantined tools fail immediately with `-32010` (`core.ErrCodeTOFURugPull`) and a `DENY` audit event.
3. **Pre-execution pipeline & HITL yield/resume ([`multiplexer.go#L477-L494`](../../internal/multiplexer/multiplexer.go#L477-L494)):** Runs `m.pipeline.RunRequest`. Any resulting `ActionSuspend` waits synchronously on [`ApprovalWaiter.WaitApproval`](../../internal/multiplexer/multiplexer.go#L77-L80). Denials (or missing approval gate) audit `DENY` and return `blocked (<qualified>): <reason>` with the interceptor's JSON-RPC code before any supervisor call starts an upstream.
4. **Idempotency cache short-circuit & commit ([`multiplexer.go#L497-L516`](../../internal/multiplexer/multiplexer.go#L497-L516)):** When `ratelimit.Limiter` attaches `idempotency_cached_result`, runs `m.pipeline.RunResponse` on the cached payload, audits `ALLOW` (`idempotency-cache-hit`), and returns without contacting the upstream. Otherwise, `m.pipeline.CommitRequest(callCtx)` commits deferred stateful request counters.
5. **Upstream forwarding & response onion pipeline ([`multiplexer.go#L518-L560`](../../internal/multiplexer/multiplexer.go#L518-L560)):** Acquires a session (`45s` timeout, `-32002` on failure), forwards with unprefixed tool name (`-32003` on transport error), rewrites `jsonrpc: "2.0"` and the caller's original `msg.ID`, runs `m.pipeline.RunResponse` (`-32004` / interceptor code on `ActionDeny`), and emits the final `ERROR` or `ALLOW` audit event via [`recordAudit`](../../internal/multiplexer/multiplexer.go#L576-L598) (applying `m.reasonScrubber`).

## Concurrent sessions & server-initiated RPC isolation

[`acquireSession`](../../internal/multiplexer/multiplexer.go#L600-L643) keys sessions in `m.sessions` by `transport.UpstreamTransport` interface pointer rather than upstream name, lazily deleting stale closed entries whose `tr` pointer no longer matches the active transport so restarts cleanly yield fresh handshakes ([`ensureInitialized`](../../internal/multiplexer/multiplexer.go#L667-L706), with `initEpoch`-guarded re-initialization on `ErrSessionExpired` in [`roundTripWithRetry`](../../internal/multiplexer/multiplexer.go#L781-L792)).

[`upstreamSession.readLoop`](../../internal/multiplexer/multiplexer.go#L708-L757) remaps sequential atomic `int64` IDs (`nextID`) across concurrent callers and handles three incoming message classes:
- **Notifications (`msg.IsNotification()`):** If `notifications/tools/list_changed`, invalidates cached compiler manifests via `toolGuard.InvalidateUpstream(s.name)`; all other upstream notifications are ignored.
- **Unsolicited server requests (`msg.IsRequest()`):** Routed out-of-band to [`dispatchUpstreamRequest`](../../internal/multiplexer/multiplexer.go#L646-L665) instead of pending response channels, preventing rogue upstreams from hijacking an in-flight call's ID. `dispatchUpstreamRequest` logs a `DENY` audit record (`ClientID: "upstream:" + upstreamName`) and replies `-32015` (`core.ErrCodeBidirectional`).
- **Responses (`msg.IsResponse()`):** Unmarshals integer `id` into `int64` and delivers to the awaiting caller channel (dropping malformed/non-int64 IDs).

## See also

- [Request lifecycle](../architecture/request-lifecycle.md) — end-to-end flow and interceptor order.
- [Discovery sanitization, risk compiler and TOFU](discovery-and-tofu.md) — `ToolGuard` implementation.
- [HITL approvals and TOTP](hitl-approvals.md) — `ApprovalWaiter` implementation.
