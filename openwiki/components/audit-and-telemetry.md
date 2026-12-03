---
type: component
title: Audit and telemetry
description: Non-blocking hash-chained Ed25519 JSONL audit logger, in-memory 100-event ring buffer, live NDJSON subscriber fan-out, DLP reason scrubbing, and OTLP/HTTP trace exporter.
tags: [audit, telemetry, otlp, ed25519, logging, tracing]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-0ae1878ddd0ee754c15fa62a
    resource: repo://internal/audit/otel.go
  - id: openwiki-source-a35bce0b2144a27effe7058e
    resource: repo://internal/audit/signer.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-f7662b0397f0d36d42e19796
    resource: repo://internal/hitl/gate.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-6ae57f54e129dbd55b7d47f7
    resource: repo://internal/sandbox/egress_proxy.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Audit and telemetry

`internal/audit` turns security, routing, HITL, discovery, and egress decisions into two parallel telemetry streams: an append-only, Ed25519-signed hash-chained JSONL file on disk (backed by a 100-event in-memory ring for live tailing) and an optional OpenTelemetry OTLP/HTTP span stream. Neither stream is allowed to stall MCP request handling.

## Which operations are audited

In Outpost v2.0.0, audit events are emitted across all five enforcement boundaries:

| Origin | Method / Action | Verdicts emitted | Trigger | Source |
| --- | --- | --- | --- | --- |
| Tool discovery | `tools/list` | `DENY` | Quarantined tool / TOFU mismatch detected | [multiplexer.go](../../internal/multiplexer/multiplexer.go#L317-L329) |
| Request / response execution | `tools/call` | `ALLOW`, `DENY`, `ERROR` | Policy, inspector, taint, DLP, sanitizer, or upstream outcome | [multiplexer.go](../../internal/multiplexer/multiplexer.go#L430-L560) |
| HITL circuit breaker | `tools/call` | `SUSPEND` | Execution paused awaiting operator decision / OTP | [gate.go](../../internal/hitl/gate.go#L225-L239) |
| Server-initiated RPC defense | upstream JSON-RPC method | `DENY` | Upstream attempts unsolicited `sampling/createMessage` or `elicitation/create` | [multiplexer.go](../../internal/multiplexer/multiplexer.go#L646-L657) |
| Sandbox egress proxy | `egress/connect` | `DENY` | Outbound TCP/HTTP destination rejected by domain allowlist or CIDR block | [egress_proxy.go](../../internal/sandbox/egress_proxy.go) |

When the multiplexer calls `recordAudit`, any configured `reasonScrubber` (`dlp.Redactor.RedactText`) strips vault secrets or DLP patterns from `Reason` and copies contextual `SpanID`, `SessionID`, `Tier`, `RiskScore`, and `Mutations` onto the event before enqueuing ([multiplexer.go](../../internal/multiplexer/multiplexer.go#L576-L598), [daemon.go](../../internal/daemon/daemon.go#L287-L291)).

## Audit event schema

Each JSONL record serializes [`audit.Event`](../../internal/audit/audit.go#L40-L59):

| Field | JSON key | Presence | Notes |
| --- | --- | --- | --- |
| Sequence | `seq` | optional (`omitempty`) | Monotonic 1-based counter assigned when signed |
| Timestamp | `timestamp` | always | UTC RFC3339 timestamp |
| Trace ID | `trace_id` | always | 32-hex normalized W3C trace ID (or `"egress"` for proxy denials) |
| Span ID | `span_id` | optional | 16-hex W3C span ID |
| Client ID | `client_id` | always | Authenticated client ID, `"gateway"`, or `"upstream:<name>"` / `"sandbox:<name>"` |
| Session ID | `session_id` | optional | MCP session identifier |
| Method | `method` | always | JSON-RPC method or `"egress/connect"` |
| Upstream | `upstream` | always | Target upstream server name |
| Tool | `tool` | always | Unqualified tool name (or cleaned host for egress denials) |
| Tier | `tier` | optional | Compiled `BlastRadius` (`TIER_0_READ` … `TIER_3_DESTRUCTIVE`) |
| Risk score | `risk_score` | optional | Session taint/FSM risk score attached by interceptors |
| Mutations | `mutations` | optional | Argument unwrapping/sanitization notes |
| Verdict | `verdict` | always | `ALLOW`, `DENY`, `ERROR`, or `SUSPEND` |
| Reason | `reason` | optional | DLP-redacted explanation |
| Duration | `duration_ms` | always | End-to-end call latency in milliseconds |
| Previous hash | `prev_hash` | optional | Previous record SHA-256 hex digest (64 zeros for genesis) |
| Hash | `hash` | optional | SHA-256 hex digest of `"<seq>:<prev_hash>:<canonical_json>"` |
| Signature | `sig` | optional | Base64 Ed25519 signature over `hash` |

## Tamper-evident Ed25519 hash chain

[`NewSignedLogger`](../../internal/audit/audit.go#L108-L134) pairs the writer goroutine with an [`audit.Signer`](../../internal/audit/signer.go#L70-L148) managed via `LoadOrCreateSigner` (`0600` private key, `0644` `audit.pub` public key). When present, the daemon defaults key paths to `<dir(master_key_path)>/audit.key` and `audit.pub` ([daemon.go](../../internal/daemon/daemon.go#L145-L163)).

At startup, [`preloadRing`](../../internal/audit/audit.go#L145-L207) scans any existing audit log file in two roles simultaneously: retaining the last `ringCapacity` (`100`) events for immediate control-plane tailing and capturing the highest `Seq` and `Hash` so new entries seamlessly continue the existing cryptographic chain before reopening the log `O_CREATE|O_APPEND|O_WRONLY` with `0600` permissions. When signing is enabled (`signer != nil`), `preloadRing` strictly decodes (`DisallowUnknownFields`) and verifies every existing entry's sequence, hash, and Ed25519 signature, aborting startup on corruption or tampering.

For every dequeued event, [`Signer.signEvent`](../../internal/audit/signer.go#L190-L210):
1. Clears `Seq`, `PrevHash`, `Hash`, and `Sig` temporarily and canonicalizes the remaining event payload via `core.CanonicalizeJSON` (RFC 8785 deterministic JSON).
2. Assigns `Seq = lastSeq + 1` and `PrevHash = lastHash` (initially `genesisPrevHash`, 64 `'0'` chars).
3. Computes `Hash = sha256("<seq>:<prev_hash>:<canonical_json>")`.
4. Signs the ASCII hex `Hash` string with the Ed25519 private key and encodes `Sig` in standard Base64.

Offline verification via `outpost audit verify` calls [`VerifyChain`](../../internal/audit/signer.go#L267-L310), reading line 1 to EOF and rejecting gaps in `Seq`, broken `PrevHash` links, tampered payloads, or invalid Ed25519 signatures.

## Async pipeline and ring buffer

```
Caller goroutine ──(RLock, non-blocking ch<-256)──▶ loop() writer
                                                      ├── 1. Signer.SignEvent(&ev)
                                                      ├── 2. Write JSONL line to 0600 file
                                                      ├── 3. otlpExporter.export(ev)
                                                      ├── 4. Append to 100-event ring
                                                      └── 5. Non-blocking fan-out to 64-slot subs
```

- [`Logger.Record`](../../internal/audit/audit.go#L209-L221) takes `sendMu.RLock()`, performs a non-blocking send to the `queueCapacity` (`256`) buffered channel, and drops the event silently without blocking the caller if the queue is full (no counter is maintained).
- [`Logger.Subscribe`](../../internal/audit/audit.go#L242-L280) copies up to `lines` entries (clamped to the 100-event ring) under `mu` and registers a `64`-slot subscriber channel drained over NDJSON by `GET /v1/audit/tail` ([control/server.go](../../internal/control/server.go#L284-L335)). Slow subscribers lose live messages rather than backpressuring the file writer ([audit.go](../../internal/audit/audit.go#L354-L366)).
- [`Logger.Close`](../../internal/audit/audit.go#L285-L299) uses `sync.Once`, acquires the write lock on `sendMu` so in-flight `Record` calls finish, closes the queue, waits for `loop` to flush and exit, waits for dispatched in-flight OTLP HTTP exports (`l.otel.wait()`), and closes subscriber channels and the file handle.

## OTLP/HTTP span exporter

When `observability.otel_endpoint` is set, [`newOTLPExporter`](../../internal/audit/otel.go#L32-L47) normalizes the URL by appending `/v1/traces` unless already present and creates a bounded HTTP exporter (`1500ms` request timeout, `sem` channel capacity `8`). If 8 exports are in flight, new spans are dropped without queuing.

[`otlpExporter.send`](../../internal/audit/otel.go#L81-L152) formats each `Event` as a single OpenTelemetry `ExportTraceServiceRequest` span named `mcp <method>` (`kind: 2` SERVER) with resource `service.name = "outpost"` and attributes:
- `mcp.client_id`, `mcp.session_id`, `mcp.upstream`, `mcp.tool`, `mcp.tier`, `mcp.verdict`, `mcp.reason`
- Span `status.code` is `1` (`OK`) when `Verdict == "ALLOW"`, and `2` (`ERROR`) for `DENY`, `ERROR`, and `SUSPEND`.

[`normalizeTraceID` and `normalizeSpanID`](../../internal/audit/otel.go#L184-L204) validate incoming W3C identifiers: a 32-hex `trace_id` is kept as-is, a 16-hex `trace_id` is left-padded with zeros, and any non-matching value is replaced with a random 16-byte hex ID; `span_id` keeps valid 16-hex IDs and substitutes random 8-byte hex values otherwise.

## See also

- [Multiplexer](multiplexer.md) — where `tools/list`, `tools/call`, and upstream RPC audit events originate.
- [HITL approvals](hitl-approvals.md) — `SUSPEND` auditing and desktop notifications.
- [Sandbox and egress](sandbox-and-egress.md) — `egress/connect` `DENY` audit events.
- [Control plane](control-plane.md) — `GET /v1/audit/tail` streaming endpoint.
