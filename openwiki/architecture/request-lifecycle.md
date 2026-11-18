---
type: architecture
title: Request lifecycle
description: Step-by-step path of a POST /mcp call through authentication, JSON-RPC dispatch, policy interception, upstream session acquisition, ID remapping and audit recording, including every early-return branch.
tags: [request-flow, jsonrpc, middleware, mcp, sequence]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Request lifecycle

Every client interaction except health checks arrives as one HTTP `POST /mcp` with a
single JSON-RPC message in the body. This page follows that message from the socket to
the upstream and back, and documents every point where the path can terminate early.

## Sequence

```
client                ingress              multiplexer          interceptor        supervisor         transport
  │                      │                     │                    │                  │                 │
  ├─POST /mcp ──────────►│                     │                    │                  │                 │
  │ Authorization:       │                     │                    │                  │                 │
  │  Bearer op_live_…    ├─sha256 compare ─────┐│                    │                  │                 │
  │                      │   (config clients)  ││                    │                  │                 │
  │                      ├─read body ≤4 MiB────┘│                    │                  │                 │
  │                      ├─Mcp-Method check─────┤                    │                  │                 │
  │                      ├─HandleMessage ──────►│                    │                  │                 │
  │                      │                     ├─parse JSON-RPC      │                  │                 │
  │                      │                     ├─notification? ──────┼─broadcast ──────►│                 │
  │                      │                     │                    │                  │                 │
  │                      │                     ├─tools/call──────────┤                  │                 │
  │                      │                     ├─RunRequest ────────►│                  │                 │
  │                      │                     │◄────Decision ───────┤                  │                 │
  │                      │                     ├─acquireSession ─────┼─────────────────►│                 │
  │                      │                     │                    │                  ├─GetTransport ──►│
  │                      │                     │                    │                  │  (may spawn)    │
  │                      │                     ├─initialize once ────┼──────────────────┼────────────────►│
  │                      │                     ├─roundTrip(tools/call)──────────────────┼────────────────►│
  │                      │                     │◄───────────────────── upstream result ───────────────────┤
  │                      │                     ├─restore client id   │                  │                 │
  │                      │                     ├─RunResponse ───────►│                  │                 │
  │                      │                     ├─audit ALLOW/DENY    │                  │                 │
  │◄──200 JSON-RPC ──────┤◄────────────────────┤                    │                  │                 │
```

## Step 1 — Authentication

`HTTPHandler.handleMCP` calls `authenticate` with the `Authorization` header
([`http.go`](../../internal/ingress/http.go) `authenticate`).

1. The header must start with the exact prefix `Bearer ` (case-sensitive).
2. The token is trimmed of surrounding space. An empty token fails.
3. The handler computes `sha256:<hex>` of the presented token.
4. It scans `cfg.Auth.Clients` and compares with `crypto/subtle.ConstantTimeCompare`.

`client.ClientConfig.TokenHash` stores the same `sha256:`-prefixed form, so the comparison
is a plain string equality with constant-time semantics. Tokens themselves are generated
by `outpost client add` as `op_live_` followed by 24 random bytes hex-encoded; only the
hash is persisted.

Failure returns HTTP 401 with a `WWW-Authenticate: Bearer realm="outpost"` header and this
body:

```json
{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"unauthorized: invalid or missing bearer token"}}
```

Success returns the client's configured `ID`, which becomes the `ClientID` for policy and
audit for the rest of the request.

The config is read through `getConfig()`, a closure that takes the daemon's read lock. A
`SIGHUP` reload therefore changes accepted tokens on the next request without restarting.

## Step 2 — Body read and header sanity check

The body is read through `io.LimitReader(r.Body, 4*1024*1024)`. Two consequences matter:

- Exactly 4 MiB is the maximum read. A larger body is silently truncated, not rejected;
  truncation almost always produces a JSON parse error downstream.
- Only read errors produce HTTP 400 with code `-32700` and message
  `failed to read request body`.

If the optional `Mcp-Method` header is present and the body contains a different
top-level `method`, the handler returns HTTP 400 with code `-32600` and message
`Mcp-Method header mismatch with JSON-RPC body`. A body that fails to parse for this
check is not rejected here; the normal parse path handles it.

## Step 3 — JSON-RPC parse and notification fast path

`Multiplexer.HandleMessage` unmarshals into `core.JSONRPCMessage`
([`multiplexer.go`](../../internal/multiplexer/multiplexer.go) `HandleMessage`).

- A malformed body returns a *response* with code `-32700` and message
  `parse error: invalid JSON-RPC payload`, delivered with **HTTP 200**. This is the one
  place where a client error is not an HTTP error.
- A missing `jsonrpc` field is defaulted to `"2.0"`; it is not validated as `"2.0"`.
- `IsNotification()` is true when `id` is absent or the JSON literal `null`.

For notifications the multiplexer returns `(nil, nil)` and the ingress writes HTTP 202
with an empty body. Before returning, any notification whose method is not
`notifications/initialized` is broadcast verbatim to every upstream currently in
`HEALTHY` state with a live transport. `notifications/initialized` is deliberately not
forwarded because each upstream session sends its own after its handshake.

## Step 4 — Method dispatch

| Method | Handler | Notes |
| --- | --- | --- |
| `initialize` | `handleInitialize` | static result, no upstream contact |
| `ping` | inline | returns `{}` |
| `tools/list` | `handleToolsList` | fans out to all upstreams |
| `tools/call` | `handleToolsCall` | policy, session, audit |
| anything else | inline | `-32601`, `method not supported by gateway: <method>` |

### initialize

The response is fixed and does not depend on configuration or upstreams:

```json
{
  "protocolVersion": "2024-11-05",
  "capabilities": {"tools": {"listChanged": false}},
  "serverInfo": {"name": "outpost", "version": "<build version>"}
}
```

`listChanged` is false, so clients are told not to expect
`notifications/tools/list_changed`. Outpost never emits one.

### tools/list

1. Snapshot upstream names from the supervisor, which returns them sorted.
2. For each name, start a goroutine with a 30-second `context.WithTimeout`.
3. Acquire the session (this may start an on-demand upstream).
4. Send `tools/list` with empty params.
5. On success, record the returned tool count on the supervisor.
6. For each tool, evaluate policy for `(clientID, upstream, tool)`. Denied tools are
   omitted entirely.
7. Rename the tool to `upstream__tool` and append.

Any error — session failure, JSON-RPC error, unparseable result — causes that upstream's
tools to be omitted with no client-visible error. A `tools/list` can therefore succeed
with a partial tool set.

Tool order is non-deterministic because goroutines append under a mutex as they finish.
Clients must not rely on ordering.

### tools/call

Detailed below.

## Step 5 — tools/call detail

### 5a. Name validation

`params.name` must be non-empty and must split into exactly two non-empty parts on the
first `__`. Otherwise the response is code `-32602` with either
`invalid params: expected tool name` or
`invalid tool name %q: expected <upstream>__<tool>`.

Because `SplitN(…, 2)` is used, a tool whose own name contains `__` is preserved: `a__b__c`
maps to upstream `a`, tool `b__c`.

### 5b. Call context and policy

A `core.CallContext` is built with a random 8-byte hex trace ID, client ID, method,
upstream and tool names, the raw request bytes, and the start timestamp.

`pipeline.RunRequest` is then invoked. The only interceptor is `PolicyInterceptor`,
which evaluates rules for `tools/call` and returns `ALLOW` or `DENY` with reason and code
`-32001`.

On denial the multiplexer records an audit event with verdict `DENY` and returns:

```
policy denied (<qualified name>): <reason>
```

with the decision's code, defaulting to `-32001` if the interceptor left it zero.

Note the ordering guarantee: **policy is evaluated before any supervisor call**, so a
denied tool never triggers an on-demand upstream start.

### 5c. Session acquisition

`acquireSession` asks the supervisor for a transport. `Supervisor.GetTransport` may:

- return the existing transport if state is `HEALTHY`;
- auto-start an upstream whose `lifecycle.mode` is `""` or `on_demand`;
- refuse with `upstream %q is in FAILED state (run `outpost upstream restart %s`)`;
- refuse with `upstream %q unavailable (state=%s)`.

The multiplexer caches one `upstreamSession` per transport pointer, keyed by the transport
interface value. Closed transports are pruned lazily on each acquisition by draining their
`Done()` channel.

### 5d. Handshake

`ensureInitialized` runs at most once per session under `initMu`. It sends:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"2024-11-05","capabilities":{},
           "clientInfo":{"name":"outpost-gateway","version":"<version>"}}}
```

then `notifications/initialized`. If the transport implements `LastStderr()`, the stderr
tail is appended to a handshake failure, which is how stdio startup bugs become visible:

```
mcp initialize handshake: <error> (stderr: line1 | line2 | …)
```

### 5e. Forwarding

A fresh 45-second context (`defaultCallTimeout`) wraps the forward. The upstream params
contain the *unprefixed* tool name and the original arguments; `_meta`, `inputResponses`
and other fields are **not** forwarded because `toolCallParams` only models `name` and
`arguments`.

The request is assigned the next `int64` from a per-session atomic counter. The pending
channel is registered before the send, so a fast response cannot be lost. The read loop
demultiplexes by numeric ID.

### 5f. Session expiry retry

`roundTripWithRetry` performs one retry when the transport returns
`transport.ErrSessionExpired`. The session resets `initialized`, re-handshakes and repeats
the request once. Any other error is returned immediately.

`ErrSessionExpired` is only produced by the streamable HTTP transport on HTTP 404 while a
session ID was set. stdio never produces it.

### 5g. Response normalisation

The upstream response is mutated in place:

```go
upstreamResp.JSONRPC = "2.0"
upstreamResp.ID = msg.ID
```

This restores the client's original ID (which may be a string, number or null) and repairs
peers that echo a different protocol version string.

### 5h. Response interception and audit

`pipeline.RunResponse` runs in reverse order. Today it always allows. If a future
interceptor returns `DENY`, the client sees code `-32004` with
`response blocked: <reason>`.

Audit verdicts:

| Situation | Verdict |
| --- | --- |
| policy denial | `DENY` |
| session/transport failure | `ERROR` |
| upstream JSON-RPC error | `ERROR` |
| successful result | `ALLOW` |
| response interception denial | `DENY` |

Every audit record carries the call's start time, trace ID, client, method, upstream, tool,
reason and duration in milliseconds.

## Failure matrix

| Failure point | HTTP status | JSON-RPC code | Message prefix |
| --- | --- | --- | --- |
| missing/invalid bearer | 401 | `-32001` | `unauthorized:` |
| body read error | 400 | `-32700` | `failed to read request body` |
| `Mcp-Method` mismatch | 400 | `-32600` | `Mcp-Method header mismatch…` |
| malformed JSON | 200 | `-32700` | `parse error:` |
| unsupported method | 200 | `-32601` | `method not supported by gateway:` |
| bad tool name | 200 | `-32602` | `invalid params:` / `invalid tool name` |
| policy denial | 200 | `-32001` | `policy denied` |
| upstream unavailable | 200 | `-32002` | `upstream %q unavailable:` |
| upstream execution error | 200 | `-32003` | `upstream execution error:` |
| response blocked | 200 | `-32004` | `response blocked:` |
| panic-free internal handler error | 500 | `-32603` | error text |

## Timing and cancellation

- `tools/list`: 30 s per upstream, in parallel; the overall request inherits the client's
  request context and the server's read-header timeout, not a body timeout.
- `tools/call`: 45 s for transport acquisition, handshake and the forwarded call combined.
- Each pending request is removed from the map on timeout, send failure or completion.
- Cancelling the HTTP request cancels the `Select` on the pending channel; the upstream
  still receives the request and its response is discarded when it arrives.

## See also

- [HTTP ingress](../components/ingress.md) — route-level details.
- [Multiplexer](../components/multiplexer.md) — session and ID mechanics.
- [Authorization](../components/authorization.md) — rule semantics.
- [Error codes](../reference/errors.md) — the consolidated table.
