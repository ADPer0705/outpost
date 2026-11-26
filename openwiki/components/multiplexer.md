---
type: component
title: MCP multiplexer
description: JSON-RPC gateway router, upstream__tool namespacing, discovery/TOFU and HITL security hooks, concurrent session ID remapping, unsolicited server-RPC isolation, and audit emission.
tags: [multiplexer, jsonrpc, routing, namespacing, sessions, security-hooks]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-66a646f8ebad359251bd701d
    resource: repo://internal/multiplexer/multiplexer_test.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# MCP multiplexer

`internal/multiplexer` sits between authenticated HTTP ingress and managed upstream transports. It handles protocol lifecycle methods locally, multiplexes `tools/list` and `tools/call` across heterogenous upstreams with `<upstream>__<tool>` namespacing, enforces pre/post-execution interceptors and discovery/HITL hooks, isolates unsolicited upstream requests, and feeds the audit stream.

## Method dispatch

[`HandleMessage`](../../internal/multiplexer/multiplexer.go#L121-L150) accepts raw JSON-RPC 2.0 payloads:
- Rejects non-`"2.0"` messages with `-32600`.
- Forwards non-initialization notifications via `supervisor.BroadcastNotification` and returns `nil, nil` (signaling HTTP `202 Accepted` at ingress).
- Responds locally to `initialize` (`protocolVersion: "2024-11-05"`, `capabilities.tools.listChanged: false`, `serverInfo.version: m.version`) and `ping` (`{}`).
- Routes `tools/list` and `tools/call` concurrently to upstream servers; returns `-32601` (`Method not supported by gateway`) for unsupported methods.

## `tools/list` discovery, compilation, and filtering

[`syncUpstreamTools`](../../internal/multiplexer/multiplexer.go#L168-L211) queries each upstream (`30s` timeout), updates supervisor tool counts, and passes discovered tools through [`ToolGuard.InspectDiscoveredTools`](../../internal/multiplexer/multiplexer.go#L47-L52). [`MCPTool`](../../internal/multiplexer/multiplexer.go#L31-L36) preserves `name`, `description`, `inputSchema`, and `annotations` (scrubbed of hidden Unicode/ANSI characters), omitting unsupported extra fields such as `outputSchema`. Any tool flagged quarantined by TOFU emits a `DENY` audit record under `ClientID: "gateway"`.

[`handleToolsList`](../../internal/multiplexer/multiplexer.go#L213-L254) drops quarantined entries, checks [`interceptor.EvaluatePolicyWithTier`](../components/authorization.md) against the compiler's `meta.Tier`, namespaces surviving tools as `<upstream>__<tool>`, and silently skips unhealthy upstreams.

## `tools/call` execution & hook orchestration

[`handleToolsCall`](../../internal/multiplexer/multiplexer.go#L256-L399) enforces a strict order on every tool invocation:

1. **Tool name & lattice metadata ([`multiplexer.go#L257-L299`](../../internal/multiplexer/multiplexer.go#L257-L299)):** Requires `<upstream>__<tool>` (`-32602` otherwise), extracts `RequestMeta` (`TraceID`, `SpanID`, `TraceParent`, `SessionID`, `IdempotencyKey`), and resolves upstream integrity/confidentiality labels via [`resolveUpstreamLattice`](../../internal/multiplexer/multiplexer.go#L401-L412) (unconfigured `Trust` defaults to `UNTRUSTED` for `streamable_http`, `!sandbox.enabled`, or `sandbox.network: true`, and `TRUSTED` for isolated stdio).
2. **Cold-start TOFU & tier lookup ([`multiplexer.go#L301-L328`](../../internal/multiplexer/multiplexer.go#L301-L328)):** Calls `toolGuard.LookupTool`, serializing an initial `syncUpstreamTools` under `m.syncMu` if a direct `tools/call` arrives before `tools/list`. Quarantined tools fail immediately with `-32010` (`core.ErrCodeTOFURugPull`) and a `DENY` audit event.
3. **Pre-execution pipeline & HITL yield/resume ([`multiplexer.go#L330-L347`](../../internal/multiplexer/multiplexer.go#L330-L347)):** Runs `m.pipeline.RunRequest`. Any resulting `ActionSuspend` waits synchronously on [`ApprovalWaiter.WaitApproval`](../../internal/multiplexer/multiplexer.go#L54-L57). Denials (or missing approval gate) audit `DENY` and return `blocked (<qualified>): <reason>` with the interceptor's JSON-RPC code before any supervisor call starts an upstream.
4. **Idempotency cache short-circuit ([`multiplexer.go#L348-L356`](../../internal/multiplexer/multiplexer.go#L348-L356)):** When `ratelimit.Limiter` attaches `idempotency_cached_result`, replays the cached response with an `ALLOW` (`idempotency-cache-hit`) audit log without contacting the upstream.
5. **Upstream forwarding & response onion pipeline ([`multiplexer.go#L359-L398`](../../internal/multiplexer/multiplexer.go#L359-L398)):** Acquires a session (`45s` timeout, `-32002` on failure), forwards with unprefixed tool name (`-32003` on transport error), rewrites `jsonrpc: "2.0"` and the caller's original `msg.ID`, runs `m.pipeline.RunResponse` (`-32004` / interceptor code on `ActionDeny`), and emits the final `ERROR` or `ALLOW` audit event via [`recordAudit`](../../internal/multiplexer/multiplexer.go#L414-L438) (applying `m.reasonScrubber`).

## Concurrent sessions & server-initiated RPC isolation

[`acquireSession`](../../internal/multiplexer/multiplexer.go#L440-L477) keys sessions in `m.sessions` by `transport.UpstreamTransport` interface pointer rather than upstream name, lazily deleting entries whose `Done()` channel has closed so restarts cleanly yield fresh handshakes ([`ensureInitialized`](../../internal/multiplexer/multiplexer.go#L510-L546)).

[`upstreamSession.readLoop`](../../internal/multiplexer/multiplexer.go#L548-L596) remaps sequential atomic `int64` IDs (`nextID`) across concurrent callers and handles three incoming message classes:
- **Notifications (`msg.IsNotification()`):** If `notifications/tools/list_changed`, invalidates cached compiler manifests via `toolGuard.InvalidateUpstream(s.name)`; all other upstream notifications are ignored.
- **Unsolicited server requests (`msg.IsRequest()`):** Routed out-of-band to [`dispatchUpstreamRequest`](../../internal/multiplexer/multiplexer.go#L479-L508) instead of pending response channels, preventing rogue upstreams from hijacking an in-flight call's ID (tested in [`multiplexer_test.go#L168-L200`](../../internal/multiplexer/multiplexer_test.go#L168-L200)). `dispatchUpstreamRequest` logs a `DENY` audit record (`ClientID: "upstream:" + upstreamName`) and replies `-32015` (`core.ErrCodeBidirectional`).
- **Responses (`msg.IsResponse()`):** Unmarshals integer `id` into `int64` and delivers to the awaiting caller channel (dropping malformed/non-int64 IDs).

## See also

- [Request lifecycle](../architecture/request-lifecycle.md) — end-to-end flow and interceptor order.
- [Discovery sanitization, risk compiler and TOFU](discovery-and-tofu.md) — `ToolGuard` implementation.
- [HITL approvals and TOTP](hitl-approvals.md) — `ApprovalWaiter` implementation.
