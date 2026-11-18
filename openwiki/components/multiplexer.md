---
type: component
title: MCP multiplexer
description: The protocol core that implements the MCP handshake, namespaces upstream tools, demultiplexes concurrent upstream responses by ID, retries expired HTTP sessions and audits every tool call.
tags: [mcp, protocol, namespacing, sessions, concurrency, jsonrpc]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-66a646f8ebad359251bd701d
    resource: repo://internal/multiplexer/multiplexer_test.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# MCP multiplexer

`multiplexer.Multiplexer` is the only component that understands MCP. It owns the gateway
handshake, the `upstream__tool` namespace, and the request/response correlation with each
upstream. It does not own process lifecycle (the [supervisor](supervisor.md)) or bytes on the
wire (the [transport](transport.md)).

## Constants

```go
const (
    mcpProtocolVersion = "2024-11-05"
    toolNamespaceSep   = "__"
    defaultCallTimeout = 45 * time.Second
)
```

None of these are configurable. There is no protocol negotiation: Outpost claims
`2024-11-05` to clients and requests the same version from upstreams regardless of what the
upstream supports. An upstream that rejects the version fails the handshake.

`tools/list` uses its own inline `30 * time.Second` per upstream, not
`defaultCallTimeout`.

## State

```go
type Multiplexer struct {
    version    string
    supervisor *supervisor.Supervisor
    pipeline   *interceptor.Pipeline
    getConfig  interceptor.ConfigProvider
    audit      *audit.Logger

    sessionsMu sync.Mutex
    sessions   map[transport.UpstreamTransport]*upstreamSession
}
```

The session map is keyed by the **transport interface value**, not by upstream name. That is
what makes restarts clean: a restarted upstream gets a new transport pointer, so a new
session is created and the old entry is pruned once its `Done()` channel closes.

Pruning happens only inside `acquireSession`, so a daemon that stops making calls retains
closed-session entries until the next call.

```go
type upstreamSession struct {
    name      string
    tr        transport.UpstreamTransport
    nextID    atomic.Int64
    pendingMu sync.Mutex
    pending   map[int64]chan core.JSONRPCMessage
    initMu    sync.Mutex
    initialized bool
}
```

Upstream request IDs start at 1 and increase monotonically per session. They are independent
of client IDs, which are restored on the way back.

## Method dispatch

```go
switch msg.Method {
case "initialize": return m.handleInitialize(msg.ID), nil
case "ping":       return okResponse(msg.ID, map[string]any{}), nil
case "tools/list": return m.handleToolsList(ctx, clientID, msg.ID), nil
case "tools/call": return m.handleToolsCall(ctx, clientID, msg, raw)
default:           return errResponse(msg.ID, -32601, "method not supported by gateway: "+msg.Method), nil
}
```

Anything else — `prompts/list`, `resources/read`, `completion/complete`, `logging/setLevel`,
`sampling/createMessage` — is rejected. There is no partial support and no capability
advertisement that would invite those calls.

## initialize

```json
{
  "protocolVersion": "2024-11-05",
  "capabilities": {"tools": {"listChanged": false}},
  "serverInfo": {"name": "outpost", "version": "<daemon version>"}
}
```

`listChanged: false` is accurate: Outpost never emits
`notifications/tools/list_changed`. The client must call `tools/list` again to observe
changes.

The handler ignores the client's requested protocol version and capabilities. A client that
demands a different version will not be negotiated down; it either accepts the answer or
disconnects.

## tools/list

```
names := supervisor.UpstreamNames()          // sorted
for each name (goroutine):
    ctx, cancel := 30s
    sess := acquireSession(name)             // may start on_demand upstream
    resp := sess.roundTripWithRetry("tools/list", {})
    if error → skip upstream silently
    supervisor.SetToolCount(name, len(tools))
    for each tool:
        if policy denies (client, name, tool) → skip
        tool.Name = name + "__" + tool.Name
        append
```

### Namespacing

The separator is inserted at the first level only. `filesystem` + `read_file` becomes
`filesystem__read_file`. A tool already named `a__b` on upstream `x` becomes `x__a__b`, and
`tools/call` splits it back into upstream `x`, tool `a__b`.

### Field loss

The intermediate type is:

```go
type mcpTool struct {
    Name        string          `json:"name"`
    Description string          `json:"description,omitempty"`
    InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}
```

Only these three fields survive the round trip. If an upstream advertises `title`,
`annotations`, `outputSchema`, `icons` or `_meta`, those fields are discarded before the
client sees the list. `inputSchema` is passed through as raw JSON, so schema contents are
preserved exactly.

### Partial results

Per-upstream failures are swallowed. A `tools/list` returns 200 even if every upstream is
down, with `{"tools":[]}`. There is no `isError`, no warning field and no log line.

The final array order depends on goroutine completion order; it is not sorted and not
stable between calls.

## tools/call

### Validation

`params.name` must be a non-empty string containing `__`. The first `__` splits upstream from
tool. Missing params or an empty name yields `-32602`
`invalid params: expected tool name`; a name without a separator yields `-32602`
`invalid tool name "<name>": expected <upstream>__<tool>`.

No check is made that the upstream exists at parse time; that happens in `acquireSession`.

### Policy

`pipeline.RunRequest` runs before session acquisition. A deny returns
`policy denied (<qualified>): <reason>` with code `-32001` (or the interceptor's code when
non-zero).

### Forwarding

```go
upstreamParams := toolCallParams{
    Name:      toolName,       // unprefixed
    Arguments: params.Arguments,
}
```

`toolCallParams` has only `name` and `arguments`, so `_meta`, `inputResponses`,
`requestState`, `task` and any future parameter are dropped. The `arguments` payload is
forwarded as an opaque `json.RawMessage`, so tool-specific fields are untouched, including
their key order.

The 45-second context covers acquisition, handshake and the call. If an on-demand upstream
takes 40 seconds to start, the call has 5 seconds left.

### Response

The upstream `result` is forwarded byte-for-byte as JSON but re-wrapped: `jsonrpc` is forced
to `2.0` and `id` is replaced with the client's original ID. An upstream error object is
forwarded unchanged apart from the ID.

### Retry

`roundTripWithRetry` retries exactly once when the transport returns
`transport.ErrSessionExpired`. It resets `initialized`, performs a new handshake, and repeats
the request. This exists for Streamable HTTP servers that drop sessions on restart or
timeout.

## Response demultiplexing

Each transport has one `readLoop` goroutine:

```go
for raw := range s.tr.Receive() {
    unmarshal
    if notification { continue }
    var upID int64
    if err := json.Unmarshal(msg.ID, &upID); err != nil { continue }
    ch := pending[upID]; delete
    if ch != nil { ch <- msg }
}
// transport closed
for id, ch := range pending { delete; close(ch) }
```

Consequences:

- Upstream **notifications are discarded**, not forwarded to clients. Progress, logging and
  list-changed notifications from upstreams never reach an agent.
- A response with a string ID, `null` ID or non-numeric ID is discarded, and the caller waits
  until timeout.
- An unknown numeric ID (already timed out) is ignored.
- Closing the channel unblocks every waiter with
  `upstream "<name>" closed connection mid-request`.

`roundTrip` removes its own pending entry on context cancellation or send failure, so a slow
upstream response arriving later finds no channel and is dropped.

## Audit integration

`recordAudit` is nil-safe. It fills an `audit.Event` from the call context:

| Event field | Source |
| --- | --- |
| `timestamp` | `CallContext.StartTime` |
| `trace_id` | random 8-byte hex generated per call |
| `client_id` | authenticated client |
| `method` | `tools/call` |
| `upstream` | unprefixed upstream name |
| `tool` | unprefixed tool name |
| `verdict` | `ALLOW`, `DENY` or `ERROR` |
| `reason` | denial or error text |
| `duration_ms` | `time.Since(start)` |

`tools/list` is not audited at all.

## Error codes emitted here

| Code | Constant use | Message |
| --- | --- | --- |
| `-32700` | parse | `parse error: invalid JSON-RPC payload` |
| `-32601` | dispatch | `method not supported by gateway: <m>` |
| `-32602` | params | `invalid params…` / `invalid tool name…` |
| `-32001` | policy | `policy denied (<name>): <reason>` |
| `-32002` | acquire | `upstream "<u>" unavailable: <err>` |
| `-32003` | forward | `upstream execution error: <err>` |
| `-32004` | response pipeline | `response blocked: <reason>` |

`errResponse` substitutes `null` when the request had no ID, so error responses are always
valid JSON-RPC.

## Tests

`internal/multiplexer/multiplexer_test.go` builds a `fakeMCPServer` transport that answers
`initialize`, `tools/list` (two tools: `echo`, `secret_wipe`) and `tools/call` (echoes the
name and arguments). It then asserts:

1. A `tools/list` for a client whose profile allows only `alpha/echo` returns exactly one
   tool named `alpha__echo`.
2. Twenty concurrent `tools/call` requests with IDs 10–29 each receive a response carrying
   their own ID, proving the pending-map demultiplexing under load.

The test passes a nil audit logger, exercising the nil guard.

## Known gaps

- No batch requests; a top-level array fails to parse.
- No request cancellation propagation: a client disconnect cancels only the local wait.
- No upstream notifications forwarded, so downstream clients never learn about upstream tool
  list changes.
- No per-call concurrency limit; 1000 concurrent calls mean 1000 pending entries.
- No capability schema validation; whatever the upstream advertises reaches the client
  (minus dropped fields).

## See also

- [Request lifecycle](../architecture/request-lifecycle.md) — ordering with ingress and audit.
- [Supervisor](supervisor.md) — how `acquireSession` starts upstreams.
- [Transport](transport.md) — framing and session expiry.
