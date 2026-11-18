---
type: reference
title: Error codes and failure semantics
description: Every JSON-RPC code, HTTP status, supervisor state string and CLI exit code Outpost can produce, with the code path and message format behind each one.
tags: [errors, jsonrpc, http-status, states, reference]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-af9b71c9cf0a0ea48bb9bd95
    resource: repo://cmd/outpost/main.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-ce0ad93f35811477bbfac2eb
    resource: repo://internal/control/types.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Error codes and failure semantics

Outpost produces errors at four layers: the HTTP listener, the JSON-RPC gateway, the
supervisor and the CLI. This page is the lookup table.

## JSON-RPC codes emitted by Outpost

| Code | Name | Emitted where | Message format |
| --- | --- | --- | --- |
| `-32700` | parse error | ingress body read, multiplexer parse | `failed to read request body` / `parse error: invalid JSON-RPC payload` |
| `-32600` | invalid request | ingress header check | `Mcp-Method header mismatch with JSON-RPC body` |
| `-32601` | method not found | multiplexer dispatch | `method not supported by gateway: <method>` |
| `-32602` | invalid params | multiplexer `tools/call` | `invalid params: expected tool name` / `invalid tool name "<n>": expected <upstream>__<tool>` |
| `-32603` | internal error | ingress handler error | the Go error string |
| `-32001` | unauthorized / denied | ingress auth, policy interceptor | `unauthorized: invalid or missing bearer token` / `policy denied (<qualified>): <reason>` |
| `-32002` | upstream unavailable | multiplexer acquire | `upstream "<name>" unavailable: <err>` |
| `-32003` | upstream execution error | multiplexer forward | `upstream execution error: <err>` |
| `-32004` | response blocked | multiplexer response pipeline | `response blocked: <reason>` |

These are the only codes Outpost originates. An upstream's own JSON-RPC error passes through
unchanged apart from the envelope:

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"unknown field 'x'","data":{…}}}
```

So a client can legitimately receive any code an upstream chooses, including `-32000`-range
server errors and implementation-defined codes.

### Decision actions

`core.DecisionAction` defines `ALLOW`, `DENY`, `SUSPEND` and `MUTATE`. Only `ALLOW` and `DENY`
are produced by the interceptor pipeline; the other two are unused constants. The pipeline
treats any action other than empty or `ALLOW` as a stop, so a future interceptor could stop
the chain without being handled specially.

## HTTP status matrix

### Ingress (`POST /mcp`)

| Status | When | Body |
| --- | --- | --- |
| 200 | any well-formed JSON-RPC request, including method errors and parse errors | JSON-RPC response |
| 202 | notification (no `id`) | empty |
| 400 | body read failure or `Mcp-Method` mismatch | JSON-RPC error |
| 401 | missing/invalid bearer token | JSON-RPC error |
| 500 | unexpected `HandleMessage` error | JSON-RPC error |

The listener also answers `GET /healthz` with 200 and `GET /mcp` with 405.

### Mux-generated responses

These are plain text, not JSON:

| Status | When | Body |
| --- | --- | --- |
| 404 | unknown path (`/metrics`, `/events`, `/health`) | `404 page not found` |
| 405 | wrong method for a known path, except `GET /mcp` | `Method Not Allowed` with `Allow` header |

`GET /mcp` is special: the handler itself writes 405 with
`SSE stream not opened; use POST /mcp`.

### Control plane (`/v1/*`)

| Status | When | Body |
| --- | --- | --- |
| 200 | success | JSON |
| 400 | unknown action or upstream operation failure | `{"error":"…"}` |
| 500 | reload failure | `{"error":"…"}` |
| 404 | unknown control path | mux plain text |

### Upstream HTTP (inside a tool call)

| Status | Effect |
| --- | --- |
| 2xx JSON | delivered as one frame |
| 2xx `text/event-stream` | parsed as SSE frames |
| 202 | success, no body |
| 404 with session ID | `ErrSessionExpired`, one retry after re-handshake |
| other 4xx/5xx | `upstream HTTP <code>: <body ≤4 KiB>` wrapped in `-32003` |

## Supervisor states

| State | Meaning | How it is reached | How it clears |
| --- | --- | --- | --- |
| `STOPPED` | no transport | initial, manual stop, idle reap | start or on-demand call |
| `CONNECTING` | launch in progress | `StartUpstream` | success or failure |
| `HEALTHY` | transport assigned | successful launch | crash or stop |
| `DEGRADED` | crashed, waiting to retry | exit watcher below threshold | backoff relaunch, stop, restart |
| `FAILED` | terminal until intervention | launch error or circuit breaker | manual start/restart |

These strings appear verbatim in `outpost status`, `outpost upstream ls` and JSON status
responses. Agent code should compare against the upper-case strings.

## Supervisor and transport messages

| Message | Source | Meaning |
| --- | --- | --- |
| `unknown upstream "<name>"` | supervisor | name not in config |
| `no transport factory configured` | supervisor | embedding bug; CLI always supplies one |
| `upstream "<name>" is in FAILED state (run `outpost upstream restart <name>`)` | `GetTransport` | breaker tripped |
| `upstream "<name>" unavailable (state=<STATE>)` | `GetTransport` | eager stopped or degraded |
| `circuit breaker tripped (<n> failures in <window>): <err>` | exit watcher | failure threshold |
| `upstream "<name>" closed connection mid-request` | `roundTrip` | transport died while waiting |
| `stdio upstream requires non-empty command` | stdio `Start` | missing `command` |
| `sandbox enabled but bwrap not found: <err>` | stdio `Start` | bubblewrap missing |
| `start process: <err>` | stdio `Start` | exec failed |
| `mcp initialize handshake: <err> (stderr: <tail>)` | multiplexer | child not speaking MCP |
| `mcp initialize error (<code>): <message>` | multiplexer | upstream rejected initialize |
| `upstream session expired (HTTP 404)` | HTTP transport | `ErrSessionExpired` |
| `http post to <url>: <err>` | HTTP transport | network failure |
| `unsupported transport "<value>" for upstream "<name>"` | `transport.Build` | bad `transport` value |

## Process and listener errors

| Message | Cause |
| --- | --- |
| `another outpost daemon is already listening on <path>` | control socket already answered |
| `listen unix <path>: …` | socket path not writable |
| `listen tcp <addr>: bind: address already in use` | port conflict |
| `read config: …` | missing config file |
| `parse config yaml: …` | invalid YAML |
| `read master key: …` | missing/unreadable key |
| `invalid master key: expected 32-byte hex string` | malformed key |
| `decrypt vault failed (wrong master key or corrupted file)` | key/vault mismatch |
| `unresolved secret reference "<ref>" for key "<k>"` | missing secret |
| `config already exists at <path> (use --force to overwrite)` | `init` guard |

## CLI exit codes

| Code | Condition |
| --- | --- |
| 0 | success, including `audit tail` interrupted with Ctrl-C |
| 1 | any returned error, including usage errors and failed `doctor` checks |
| 2 | never produced |

Cobra usage text is suppressed (`SilenceUsage`, `SilenceErrors`), so a missing positional
argument yields only `error: accepts 1 arg(s), received 0`.

With `--json`, `main` prints:

```json
{
  "error": "<message>"
}
```

to stdout and exits 1. `doctor --json` may print its report object first and the error object
second.

## Failure ordering guarantees

For `tools/call`, the order is fixed:

1. HTTP authentication
2. JSON-RPC parse and dispatch
3. tool name validation
4. policy request interceptors
5. supervisor transport acquisition
6. initialize handshake (first call per transport)
7. forwarded call
8. response interceptors
9. audit record

A failure at any step skips the rest. In particular, a policy denial never starts an
on-demand upstream, and a session acquisition failure never produces an audit `ALLOW`.

For `tools/list`, policy filtering happens per tool **after** the upstream answers, so a
denied tool still consumes upstream work. Upstream failures are skipped rather than reported.

## See also

- [Troubleshooting](../guides/troubleshooting.md) — symptom-first diagnosis.
- [HTTP API reference](http-api.md) — request and response bodies.
- [Multiplexer](../components/multiplexer.md) — code paths in context.
