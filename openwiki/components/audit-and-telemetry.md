---
type: component
title: Audit and telemetry
description: The asynchronous JSONL audit logger, its ring buffer and subscriber fan-out, the OTLP trace exporter, and the exact Event schema recorded for tools/call.
tags: [audit, observability, jsonl, otlp, tracing, logging]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-0ae1878ddd0ee754c15fa62a
    resource: repo://internal/audit/otel.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Audit and telemetry

Two outputs record what Outpost did: a newline-delimited JSON file (the audit trail) and,
optionally, OTLP traces POSTed to an HTTP collector. Both are fed by the same `audit.Event`
and both are best-effort: neither can block or fail a tool call.

## Where events come from

Only `tools/call` produces audit records. `Multiplexer.recordAudit` is called from five
places: policy denial, session acquisition failure, upstream execution error, response
interception denial and success. `tools/list`, `initialize`, `ping` and notifications are
not audited.

| Call site | Verdict | Reason |
| --- | --- | --- |
| policy interceptor denied | `DENY` | interceptor reason |
| acquireSession failed | `ERROR` | transport error text |
| roundTrip failed | `ERROR` | transport error text |
| response interceptor denied | `DENY` | interceptor reason |
| upstream returned `error` | `ERROR` | upstream error message |
| upstream returned `result` | `ALLOW` | empty |

A nil logger is tolerated: `recordAudit` returns immediately when `m.audit == nil`. That is
how tests construct a multiplexer without a log file.

## Event schema

```json
{
  "timestamp": "2026-11-18T16:22:41.193812Z",
  "trace_id": "9f2c1d4ba7e05311",
  "client_id": "opencode-local",
  "method": "tools/call",
  "upstream": "github",
  "tool": "search_code",
  "verdict": "ALLOW",
  "reason": "",
  "duration_ms": 137
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `timestamp` | RFC 3339 with nanoseconds | call start time, UTC |
| `trace_id` | 16 hex characters | 8 random bytes per call |
| `client_id` | string | the authenticated client `id` |
| `method` | string | always `tools/call` today |
| `upstream` | string | upstream name before namespacing |
| `tool` | string | unprefixed upstream tool name |
| `verdict` | `ALLOW`/`DENY`/`ERROR` | final enforcement outcome |
| `reason` | string, omitted when empty | denial or error text |
| `duration_ms` | integer | wall time from context creation to record |

Duration includes policy evaluation, on-demand upstream start, handshake and the forwarded
call, because `StartTime` is set before `RunRequest`.

## Logger construction

`audit.NewLogger(logPath, otelEndpoint)`:

1. Creates the parent directory with mode `0700` when a path is set.
2. Calls `preloadRing`, which streams the whole existing file and keeps only the last 100
   parseable lines. A multi-gigabyte audit file is therefore fully scanned at startup;
   startup time grows with log size even though memory does not.
3. Opens the file with `O_CREATE|O_APPEND|O_WRONLY`, mode `0600`.
4. Starts the writer goroutine.

When `observability.audit_log` is empty, no file is opened and events exist only in the ring
and for live subscribers. The OTLP exporter is created independently; an empty endpoint
disables it.

## Write path

```
tools/call completes
      │
      ▼
Logger.Record(Event)          buffered channel, capacity 256
      │  full? → dropped++, return
      ▼
loop()                        single writer goroutine
      ├─ marshal + "\n" → file (if open)
      ├─ otelExporter.export    non-blocking, semaphore of 8
      └─ lock
           ├─ appendRing  (100 events)
           └─ for each subscriber: non-blocking send (buffer 64)
```

Ordering within a single call is preserved because one goroutine drains the channel. Across
concurrent calls, file order is completion order, which may differ from start order;
`timestamp` is the reliable sort key.

No fsync is performed. A crash can lose buffered OS writes. The file is opened in append
mode, so multiple daemons pointed at the same path would interleave lines.

## Ring buffer and subscription

`Subscribe(lines)` returns `(history, stream, unsubscribe)`:

- `history` is a copy of the last `lines` ring entries, or nil when `lines <= 0`.
- `stream` is a fresh channel buffered at 64.
- `unsubscribe` is idempotent: it deletes and closes the channel only if still registered.

After `Close`, `Subscribe` returns a nil history and an already-closed channel, so a tail
handler terminates instead of blocking.

The ring is capped at 100 entries and does not grow. `preloadRing` and the live loop share
`appendRing`, which shifts the slice once full.

`DroppedCount()` reports the number of events discarded at the queue. Nothing surfaces this
value over HTTP, so monitoring it requires either in-process instrumentation or noticing
gaps in the JSONL file.

## Audit tail over the control socket

`GET /v1/audit/tail?lines=N&follow=true|false` streams `application/x-ndjson`
([`control/server.go`](../../internal/control/server.go) `handleAuditTail`):

1. `lines` defaults to 20; non-numeric or negative values also fall back to 20.
2. `follow` is true for `true` or `1`.
3. History is encoded first, then `Flush()` is called explicitly through
   `http.NewResponseController`.
4. In follow mode, the handler selects on request context and the subscription channel.

Unsubscribing on return is deferred, so a client disconnect cleans up the subscription even
mid-stream.

The CLI renders this stream in human form:

```
16:22:41.193  ALLOW  [opencode-local]  github__search_code              (137ms)
16:23:02.004  DENY   [opencode-local]  filesystem__delete_file          (0ms)  matched explicit deny rule
```

with `--json` emitting one JSON object per line instead.

## OTLP export

`newOTLPExporter` normalizes the endpoint:

- trims whitespace and trailing slashes;
- empty string returns `nil`, disabling export;
- appends `/v1/traces` unless the endpoint already ends with it.

Each event becomes one OTLP/HTTP JSON span posted with a 1.5-second client timeout. The
exporter allows at most 8 concurrent POSTs; beyond that events are silently skipped.

Span construction:

| Field | Value |
| --- | --- |
| `traceId` | the event trace ID, padded or randomized |
| `spanId` | 8 fresh random bytes (16 hex) |
| `name` | `mcp.<method>` |
| `kind` | 2 (`SPAN_KIND_SERVER`) |
| `startTimeUnixNano` | event timestamp |
| `endTimeUnixNano` | start + duration, at least 1 ms later |
| `status.code` | 1 for `ALLOW`, 2 otherwise |
| `status.message` | the reason string |
| attributes | `mcp.client_id`, `mcp.upstream`, `mcp.tool`, `mcp.verdict`, `mcp.reason` |
| resource | `service.name=outpost` |
| scope | `outpost.audit` |

`normalizeTraceID` expects 16 or 32 hex characters. A 16-character ID is left-padded to 32
with zeros; anything else is replaced by a fresh random 16-byte ID, which breaks trace
correlation for that span rather than rejecting it.

Limitations worth knowing:

- The exporter sends no authentication headers, so it works only with collectors that accept
  unauthenticated OTLP/HTTP on the configured URL.
- It does not inspect the response status or body; a rejected export is invisible.
- `spanId` is unrelated to any upstream span, so upstream traces are not joined.
- There is no batching, retry, or shutdown flush; a process exit can drop queued exports.

## Operational notes

- Rotating the audit file while the daemon runs does not reopen it; the open descriptor keeps
  writing to the old inode.
- `outpost audit tail --follow` talks to the control socket, not the file, so it sees events
  even when `audit_log` is empty.
- Because the ring stores the last 100 events, `--lines` values above 100 cap out at 100.
- A `DENY` with `duration_ms: 0` is normal for policy rejections: the timestamp is taken
  immediately before policy evaluation.

## See also

- [Runtime model](../architecture/runtime-model.md) — buffering and the shutdown race.
- [Control plane](control-plane.md) — the tail endpoint.
- [Operations guide](../guides/operations.md) — reading and rotating logs.
