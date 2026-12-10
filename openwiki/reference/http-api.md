---
type: reference
title: HTTP API reference
description: Exact HTTP wire headers, status codes, JSON-RPC 2.0 request/response shapes, and Unix-socket /v1/* control endpoints for Outpost.
tags:
  - http
  - api
  - reference
  - mcp
  - json-rpc
  - control-plane
  - ndjson
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-ce0ad93f35811477bbfac2eb
    resource: repo://internal/control/types.go
  - id: openwiki-source-2b6db7cde33ff2c7f30de374
    resource: repo://internal/ingress/hardening.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b98c68c57c0df581c2295736
    resource: repo://internal/ingress/validator.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# HTTP API reference

Outpost serves two HTTP listeners with no TLS termination, CORS headers, HTTP/2 push, or WebSockets:

| Interface | Address | Auth | Content types |
| --- | --- | --- | --- |
| MCP ingress | `server.listen` (default `127.0.0.1:30000`) | `Authorization: Bearer <token>` + `Host`/`Origin` check | `application/json` |
| Control plane | Unix domain socket (`$XDG_RUNTIME_DIR/outpost/admin.sock`) | `0700` dir + `0600` socket permissions | `application/json`, `application/x-ndjson` |

## Ingress routes

### `GET /healthz`

Unauthenticated liveness probe returning `200 OK` (`application/json`) `{"ok":true}` ([`http.go`](../../internal/ingress/http.go#L1-L120)).

### `GET /mcp`

Validates `Host` and `Origin` via `ValidateHostAndOrigin` (`403 Forbidden` on failure), then replies `405 Method Not Allowed` with `Allow: POST` and body `"method not allowed: use POST /mcp"` ([`http.go`](../../internal/ingress/http.go#L1-L120)).

### `POST /mcp`

| Header | Required | Behavior | Source |
| --- | --- | --- | --- |
| `Host` | yes | Must match `allowed_hosts` or loopback name/port (`403` otherwise) | [`hardening.go`](../../internal/ingress/hardening.go#L1-L91) |
| `Origin` | no | If present, must match `allowed_origins` (`403` otherwise) | [`hardening.go`](../../internal/ingress/hardening.go#L1-L91) |
| `Authorization` | yes | Case-sensitive `"Bearer <token>"` verified constant-time against `token_hash`; stripped immediately after validation | [`http.go`](../../internal/ingress/http.go#L1-L407) |
| `Mcp-Method` | no | If present, must equal parsed JSON-RPC `method` (`400` `-32600` otherwise) | [`http.go`](../../internal/ingress/http.go#L1-L407) |
| `Mcp-Session-Id` | on demand | Minted on `initialize`; verified client-bound within `30m` TTL (`404` across clients/expired); required if `require_session_id: true` (`400`) | [`http.go`](../../internal/ingress/http.go#L1-L407) |
| `Traceparent` | no | Incoming W3C trace ID preserved with fresh 16-hex span ID (or randomly minted) and echoed in response | [`http.go`](../../internal/ingress/http.go#L1-L407) |
| `X-Idempotency-Key` | no | Enables retry deduplication for `TIER_1_WRITE`+ calls during `idempotency_ttl` | [`http.go`](../../internal/ingress/http.go#L1-L407) |

- **Body constraints:** Bounded by `http.MaxBytesReader` at `server.max_body_bytes` (default `4 MiB`, returning HTTP `413` `-32600`). [`ParseStrictJSONRPC`](../../internal/ingress/validator.go#L1-L89) requires single objects (`batch [...]` rejected with `400` `-32600`), exact `jsonrpc: "2.0"`, scalar string/int64/`null` IDs, and non-empty `method`. Notifications return `202 Accepted` with an empty body.

#### Gateway MCP methods

- `initialize`: Returns `protocolVersion: "2024-11-05"`, `capabilities.tools.listChanged: false`, `serverInfo: {name: "outpost", version}` and sets `Mcp-Session-Id`.
- `ping`: Returns `{}`.
- `tools/list`: Aggregates healthy upstreams (`30s` cap), omits TOFU-quarantined and policy-denied tools, prefixes names as `<upstream>__<tool>`, emits `name`, `description`, `inputSchema`, and sanitized `annotations`, with no pagination cursor ([`multiplexer.go`](../../internal/multiplexer/multiplexer.go#L1-L400)).
- `tools/call`: Runs full pre/post security pipeline, forwards only `{name, arguments}` with unprefixed tool name, and restores `jsonrpc: "2.0"` and caller `id`.

## Control plane routes (`/v1/*` on `admin.sock`)

Registered in [`control/server.go`](../../internal/control/server.go#L120-L235) (note there is no HTTP `/v1/policy/check` route; use `outpost policy check --json`):

| Endpoint | Method | Notes & schema ([`control/types.go`](../../internal/control/types.go#L1-L139)) |
| --- | --- | --- |
| `/v1/status` | `GET` | `DaemonStatus` (`version`, `pid`, `uptime_sec`, `listen_addr`, `socket_path`, `upstreams[]`) |
| `/v1/upstreams` | `GET` | `[]UpstreamStatus` sorted by name |
| `/v1/upstreams/{name}/{action}` | `POST` | `action` ∈ `start`, `stop`, `restart` |
| `/v1/reload` | `POST` | Hot-reloads config, vault, DLP, and supervisor |
| `/v1/audit/tail` | `GET` | `application/x-ndjson` stream (`lines=20`, `follow=true\|1`) of `audit.Event` (`seq`, `timestamp`, `trace_id`, `span_id`, `client_id`, `session_id`, `method`, `upstream`, `tool`, `tier`, `risk_score`, `mutations`, `verdict`, `reason`, `duration_ms`, `prev_hash`, `hash`, `sig`) ([`audit.go`](../../internal/audit/audit.go#L1-L100)) |
| `/v1/tofu` | `GET` | `[]TOFUPin` showing pin hashes, compiled tiers, and quarantine reasons |
| `/v1/tofu/{action}` | `POST` | `action` ∈ `approve`, `revoke` (`{"tool":"up__t"}`), `reset` (`{"upstream":"up"}`); `64 KiB` body cap |
| `/v1/approvals` | `GET` | `[]PendingApprovalView` (active HITL suspended requests with redacted argument previews) |
| `/v1/approvals/{id}/decide` | `POST` | `ApprovalDecisionRequest` (`{approve, otp, reason}`); `64 KiB` body cap |
| `/v1/sessions` | `GET` | `[]SessionView` (session FSM states, taint, sensitivity, risk scores) |
| `/v1/sessions/{id}/reset` | `POST` | Clears session FSM risk & taint (`404` if session unknown) |

## Encoding details & curl examples

All JSON helpers use `json.Encoder` with `SetEscapeHTML(false)` and `Content-Type: application/json`.

```bash
# Control plane queries
curl -sS --unix-socket "$XDG_RUNTIME_DIR/outpost/admin.sock" http://outpost.local/v1/tofu
curl -sS --unix-socket "$XDG_RUNTIME_DIR/outpost/admin.sock" http://outpost.local/v1/approvals
curl -sS --unix-socket "$XDG_RUNTIME_DIR/outpost/admin.sock" http://outpost.local/v1/sessions
```

## See also

- [HTTP ingress](../components/ingress.md) — implementation walkthrough.
- [Control plane](../components/control-plane.md) — `Controller` interface and CLI client.
- [Error codes](errors.md) — JSON-RPC and HTTP error matrix.
