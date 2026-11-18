---
type: "Reference"
title: "HTTP API reference"
openwiki_generated: true
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-ce0ad93f35811477bbfac2eb
    resource: repo://internal/control/types.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---


# HTTP API reference

Outpost serves two HTTP interfaces:

| Interface | Address | Auth | Content types |
| --- | --- | --- | --- |
| MCP ingress | `server.listen`, default `127.0.0.1:8080` | `Authorization: Bearer <token>` | `application/json` |
| Control plane | Unix socket, default `$XDG_RUNTIME_DIR/outpost/admin.sock` | filesystem permissions only | `application/json`, `application/x-ndjson` |

Neither interface supports TLS, CORS, HTTP/2 push or WebSockets.

## JSON-RPC envelope

Every ingress request and response uses a single object (never an array):

```go
type JSONRPCMessage struct {
    JSONRPC string          `json:"jsonrpc"`
    ID      json.RawMessage `json:"id,omitempty"`
    Method  string          `json:"method,omitempty"`
    Params  json.RawMessage `json:"params,omitempty"`
    Result  json.RawMessage `json:"result,omitempty"`
    Error   *JSONRPCError   `json:"error,omitempty"`
}

type JSONRPCError struct {
    Code    int             `json:"code"`
    Message string          `json:"message"`
    Data    json.RawMessage `json:"data,omitempty"`
}
```

Rules observed by Outpost:

- `jsonrpc` is defaulted to `"2.0"` when absent; it is never validated.
- `id` is echoed byte-for-byte (string, number or null). Notifications omit it.
- A message with a missing or `null` id is a notification.
- Batch arrays fail to unmarshal and produce `-32700`.

## Ingress routes

### GET /healthz

No authentication.

```
HTTP/1.1 200 OK
Content-Type: application/json

{"ok":true}
```

Exactly three keys-worth of bytes, no trailing newline. It reports liveness only; it does not
check upstreams or the vault.

### GET /mcp

No authentication. Always:

```
HTTP/1.1 405 Method Not Allowed
Allow: POST
Content-Type: text/plain; charset=utf-8

SSE stream not opened; use POST /mcp
```

### POST /mcp

Required headers:

| Header | Required | Notes |
| --- | --- | --- |
| `Authorization` | yes | `Bearer op_live_…` |
| `Content-Type` | no | not validated |
| `Mcp-Method` | no | if present, must match `method` |
| `Accept` | no | ignored |

Body: one JSON-RPC message, read up to 4 MiB.

Responses:

| Case | Status | Body |
| --- | --- | --- |
| result | 200 | result object |
| error object | 200 | error object |
| notification | 202 | empty |
| auth failure | 401 | error object |
| read failure | 400 | error object |
| header mismatch | 400 | error object |
| handler failure | 500 | error object |

#### initialize

Request:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"2024-11-05","capabilities":{},
           "clientInfo":{"name":"my-agent","version":"1.0.0"}}}
```

Response:

```json
{"jsonrpc":"2.0","id":1,
 "result":{"capabilities":{"tools":{"listChanged":false}},
           "protocolVersion":"2024-11-05",
           "serverInfo":{"name":"outpost","version":"1.0.0"}}}
```

The params are ignored. Any protocol version is answered with `2024-11-05`.

#### ping

Request: `{"jsonrpc":"2.0","id":2,"method":"ping"}`

Response: `{"jsonrpc":"2.0","id":2,"result":{}}`

#### tools/list

Request: `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`

Response:

```json
{"jsonrpc":"2.0","id":3,
 "result":{"tools":[
   {"name":"filesystem__read_file",
    "description":"Read a file",
    "inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},
   {"name":"github__search_code",
    "description":"Search code",
    "inputSchema":{"type":"object","properties":{}}}
 ]}}
```

Tool object fields Outpost emits: `name`, `description` (omitted when empty),
`inputSchema` (omitted when absent). Everything else an upstream advertises is dropped.

Behavior:

- Names are always `<upstream>__<tool>`.
- Policy-denied tools are absent.
- Upstreams that fail or exceed 30 seconds contribute nothing.
- Order is not stable.
- No `nextCursor`.

#### tools/call

Request:

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call",
 "params":{"name":"filesystem__read_file","arguments":{"path":"/srv/data/a.txt"}}}
```

Response: the upstream's result with a repaired envelope. Shape depends entirely on the
upstream:

```json
{"jsonrpc":"2.0","id":4,
 "result":{"content":[{"type":"text","text":"hello"}],"isError":false}}
```

Errors:

| Condition | Code |
| --- | --- |
| missing/blank name | `-32602` |
| name without `__` | `-32602` |
| policy denial | `-32001` |
| upstream not startable | `-32002` |
| transport failure | `-32003` |
| response interceptor denial | `-32004` |
| upstream threw | upstream's own code |

Only `name` and `arguments` are forwarded. `_meta`, `inputResponses`, `requestState` and
`task` are dropped.

#### Notifications

```json
{"jsonrpc":"2.0","method":"notifications/initialized"}
```

Response: `202 Accepted`, empty body. Any notification other than
`notifications/initialized` is also forwarded verbatim to healthy upstreams.

## Control plane routes

Connection base is irrelevant because the client dials the socket directly; any path works
with `curl --unix-socket`.

```bash
curl --unix-socket /run/user/1000/outpost/admin.sock http://localhost/v1/status
```

### GET /v1/status

```json
{
  "version": "1.0.0",
  "pid": 48211,
  "uptime_sec": 1734,
  "listen_addr": "127.0.0.1:8080",
  "socket_path": "/run/user/1000/outpost/admin.sock",
  "upstreams": [
    {
      "name": "filesystem",
      "transport": "stdio",
      "state": "HEALTHY",
      "pid": 48244,
      "tool_count": 11,
      "restart_count": 0,
      "last_error": "",
      "last_healthy_at": "2026-11-18T16:01:02.114Z"
    }
  ]
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `version` | string | build version |
| `pid` | int | daemon PID |
| `uptime_sec` | int | truncated seconds |
| `listen_addr` | string | configured `server.listen` |
| `socket_path` | string | actual bound socket |
| `upstreams` | array | sorted by name |

`UpstreamStatus`:

| Field | Type | Omitempty | Notes |
| --- | --- | --- | --- |
| `name` | string | no | map key |
| `transport` | string | no | configured value |
| `state` | string | no | `STOPPED`…`FAILED` |
| `pid` | int | yes | 0 for HTTP, omitted |
| `tool_count` | int | no | last successful list |
| `restart_count` | int | no | automatic + manual |
| `last_error` | string | yes | last failure text |
| `last_healthy_at` | RFC3339 | yes | nil before first success |

### GET /v1/upstreams

Same array, unwrapped:

```json
[{"name":"filesystem","transport":"stdio","state":"HEALTHY","pid":48244,
  "tool_count":11,"restart_count":0,"last_healthy_at":"2026-11-18T16:01:02.114Z"}]
```

### POST /v1/upstreams/{name}/{action}

`action` ∈ `start`, `stop`, `restart`.

Success:

```json
{"status":"ok","upstream":"filesystem","action":"restart"}
```

Failure (HTTP 400):

```json
{"error":"unknown upstream \"nope\""}
```

Path values are decoded by `r.PathValue`; names containing `/` cannot be expressed.

### POST /v1/reload

```json
{"status":"reloaded"}
```

Failure (HTTP 500):

```json
{"error":"parse config yaml: yaml: line 12: did not find expected key"}
```

### GET /v1/audit/tail

Query:

| Parameter | Default | Values |
| --- | --- | --- |
| `lines` | 20 | non-negative integer; invalid → 20 |
| `follow` | false | `true` or `1` |

Response headers:

```
HTTP/1.1 200 OK
Content-Type: application/x-ndjson
```

Body: one JSON `audit.Event` per line, history first, then live frames when following.

```json
{"timestamp":"2026-11-18T16:22:41.193812Z","trace_id":"9f2c1d4ba7e05311","client_id":"opencode-local","method":"tools/call","upstream":"filesystem","tool":"read_file","verdict":"ALLOW","reason":"","duration_ms":12}
```

| Field | Type | Notes |
| --- | --- | --- |
| `timestamp` | RFC3339Nano | call start, UTC |
| `trace_id` | 16 hex | per call |
| `client_id` | string | authenticated ID |
| `method` | string | `tools/call` |
| `upstream` | string | unprefixed |
| `tool` | string | unprefixed |
| `verdict` | string | `ALLOW`, `DENY`, `ERROR` |
| `reason` | string | omitted when empty |
| `duration_ms` | int | start to record |

There is no filter parameter, no `Last-Event-ID` and no keep-alive comment lines. A proxy or
client that buffers NDJSON will delay events; use `--no-buffer` with curl.

## Policy check over HTTP

There is no HTTP endpoint for policy evaluation. `control.PolicyCheckResponse` exists as a
type shared with the CLI, but the control server never registers a route for it:

```go
type PolicyCheckResponse struct {
    Allowed bool   `json:"allowed"`
    Profile string `json:"profile"`
    Rule    string `json:"matched_rule"`
    Reason  string `json:"reason"`
}
```

Use `outpost policy check --json` instead.

## Header and encoding details

- JSON responses are produced by `json.Encoder` with `SetEscapeHTML(false)`, so `<`, `>` and
  `&` are not escaped, and every response ends with `\n`.
- Content-Type is exactly `application/json`, without `; charset=utf-8`.
- Numeric IDs are preserved as JSON numbers; large integers beyond float precision are still
  safe because `id` is `json.RawMessage`.
- Result objects built by Outpost (initialize, ping) have alphabetically ordered keys because
  they pass through `map[string]any`.

## curl recipes

```bash
TOKEN=op_live_…

# health
curl -sS http://127.0.0.1:8080/healthz

# handshake
curl -sS http://127.0.0.1:8080/mcp -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

# list tools
curl -sS http://127.0.0.1:8080/mcp -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

# call a tool
curl -sS http://127.0.0.1:8080/mcp -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"filesystem__read_file","arguments":{"path":"/tmp/x"}}}'

# control plane
curl -sS --unix-socket "$XDG_RUNTIME_DIR/outpost/admin.sock" http://localhost/v1/status
curl -sS --unix-socket "$XDG_RUNTIME_DIR/outpost/admin.sock" -X POST \
  http://localhost/v1/upstreams/filesystem/restart
curl -sSN --unix-socket "$XDG_RUNTIME_DIR/outpost/admin.sock" \
  'http://localhost/v1/audit/tail?lines=50&follow=true'
```

## See also

- [HTTP ingress](../components/ingress.md) — implementation details and limits.
- [Control plane](../components/control-plane.md) — lifecycle and security model.
- [Error codes](errors.md) — numeric reference.
