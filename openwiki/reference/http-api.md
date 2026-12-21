---
type: reference
title: HTTP API (MCP ingress)
description: The POST /mcp wire contract — check order, auth, strict JSON-RPC, sessions, headers, and supported methods.
tags: [reference, http-api, mcp, ingress]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-97e6b817dd8b91e2312a2551
    resource: repo://internal/ingress/doc.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# HTTP API (MCP ingress)

Base URL: `http://127.0.0.1:30000` by default (`server.listen`). All MCP traffic is a single endpoint.

## Endpoints

| Route | Behavior |
|---|---|
| `GET /healthz` | Unauthenticated liveness: `{"ok":true}` |
| `GET /mcp` | `405 Method Not Allowed` with `Allow: POST` (after Host/Origin validation) — there is no SSE stream |
| `POST /mcp` | The MCP gateway (below) |

## POST /mcp check order

Checks run in a fixed order; the first failure wins:

1. **Host/Origin** (`403`) — DNS-rebinding defense against `server.allowed_hosts`/`allowed_origins`.
2. **Bearer auth** (`401`, `WWW-Authenticate: Bearer realm="outpost"`) — exactly one `Authorization: Bearer <token>` header (duplicates rejected); token is SHA-256-hashed and compared to configured client hashes in constant-time form; the header is stripped before dispatch.
3. **Body limit** (`413`) — `server.max_body_bytes`, default 4 MiB. Oversize is rejected, never truncated.
4. **Strict JSON-RPC** (`400`/`-32700`/`-32600`) — single frame, scalar `id`, no batch arrays, `jsonrpc: "2.0"`.
5. **`Mcp-Method` consistency** (`400`) — if the header is sent, it must equal the body's method.
6. **Session** — `initialize` mints a client-bound `Mcp-Session-Id` (`30 min` idle TTL, blocked with `403` while the client has a quarantined session, rate-limited at `2/s` burst `5` and capped at `1024` global / `64` per client with `429`/`-32014`); later requests must present their own session (`404` cross-client, `400` if `require_session_id`); duplicate headers rejected.
7. **Propagation** — W3C `traceparent` and `X-Idempotency-Key` are forwarded into request metadata. Notifications (no `id`) return `202 Accepted`. Unhandled ingress/dispatcher errors return `500`.

## Methods

Implemented: `initialize` (protocol `2024-11-05`, tools capability only, `listChanged: false`), `ping`, `tools/list`, `tools/call`. Client notifications `notifications/roots/list_changed` and `notifications/progress` are broadcast upstream; other notifications are ignored. Everything else — prompts, resources, completions, sampling responses — returns `-32601`. See [Connect an agent](../guides/connect-an-agent.md) for client setup and [Errors and limits](errors-and-limits.md) for codes.

## Response shape

JSON-RPC 2.0 objects with the caller's `id` restored. Gateway security denials are normal JSON-RPC errors (`-32001…-32015`) at HTTP 200; transport-level failures map to the HTTP statuses above. Result payloads have passed the reverse pipeline (sanitization + DLP), so successful responses are already scrubbed.
