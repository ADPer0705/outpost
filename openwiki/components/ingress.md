---
type: component
title: HTTP ingress
description: Loopback/origin DNS rebinding firewall, bearer authentication, hard 413 body limits, strict JSON-RPC 2.0 parsing, client-bound MCP sessions, and W3C traceparent injection.
tags: [ingress, http, auth, dns-rebinding, json-rpc, sessions, traceparent]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-2b6db7cde33ff2c7f30de374
    resource: repo://internal/ingress/hardening.go
  - id: openwiki-source-7ad4a066465c4401bb9e7c7f
    resource: repo://internal/ingress/http_test.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b98c68c57c0df581c2295736
    resource: repo://internal/ingress/validator.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# HTTP ingress

`internal/ingress` exposes the MCP Streamable HTTP endpoint (`POST /mcp`) and enforces transport-layer authentication, DNS rebinding protection, strict frame validation, client-bound session management, and W3C trace context propagation before messages reach the multiplexer.

## Registered routes

[`HTTPHandler.Register`](../../internal/ingress/http.go#L50-L67) registers three routes—and nothing else (no `/metrics`, CORS headers, TLS termination, or open GET SSE streams):

| Route | Auth required | Host/Origin checked | Response | Source |
| --- | --- | --- | --- | --- |
| `GET /healthz` | no | no | `200 OK` `{"ok":true}` | [http.go#L51-L54](../../internal/ingress/http.go#L51-L54) |
| `GET /mcp` | no | yes (`403` on failure) | `405 Method Not Allowed`, `Allow: POST`, `"method not allowed: use POST /mcp"` | [http.go#L56-L64](../../internal/ingress/http.go#L56-L64) |
| `POST /mcp` | yes | yes (`403` on failure) | `200`, `202`, `400`, `401`, `403`, `404`, `413`, or `500` | [http.go#L66-L165](../../internal/ingress/http.go#L66-L165) |

## `POST /mcp` request pipeline

Every inbound call passes sequentially through seven checks ([`handleMCP`](../../internal/ingress/http.go#L69-L165)):

### 1. DNS rebinding Host & Origin guard

[`ValidateHostAndOrigin`](../../internal/ingress/hardening.go#L11-L71) runs first on both `GET /mcp` and `POST /mcp`:
- Rejects missing `Host` or any hostname outside `server.allowed_hosts` and loopback names (`localhost`, `127.0.0.1`, `::1`, enforcing port match against `server.listen` when both specify a port).
- Rejects any non-empty browser `Origin` header not listed in `server.allowed_origins` (supporting `"*"` only if explicitly configured).
- Failures return `403 Forbidden` (with `-32001` JSON-RPC error on `POST /mcp`).

### 2. Constant-time bearer authentication

Before touching `r.Body`, [`authenticate`](../../internal/ingress/http.go#L230-L249) requires a case-sensitive `"Bearer "` prefix, hashes the trimmed token into `"sha256:" + hex(sha256(token))`, and compares against configured `auth.clients[].token_hash` values with `subtle.ConstantTimeCompare`. Missing or invalid tokens return HTTP `401 Unauthorized` with header `WWW-Authenticate: Bearer realm="outpost"` and `-32001` `"unauthorized: invalid or missing bearer token"` ([`http.go#L77-L86`](../../internal/ingress/http.go#L77-L86)).

### 3. Hard body limit (`413` on overflow)

Instead of silent truncation, [`http.go#L88-L104`](../../internal/ingress/http.go#L88-L104) wraps `r.Body` in `http.MaxBytesReader(w, r.Body, maxBytes)` (configured via `server.max_body_bytes`, defaulting to `4 MiB` at [`http.go#L23`](../../internal/ingress/http.go#L23)). Excess payloads return HTTP `413 Request Entity Too Large` (`-32600`), while I/O read failures yield HTTP `400` (`-32700`).

### 4. Strict JSON-RPC 2.0 validation & `Mcp-Method` check

[`ParseStrictJSONRPC`](../../internal/ingress/validator.go#L15-L65) rejects:
- Empty payloads (`-32600`), JSON-RPC batch arrays `[...]` (`-32600`), and non-object inputs (`-32700`).
- Missing or non-`"2.0"` `jsonrpc` field (`-32600`).
- Non-scalar, fractional, exponent, or boolean `id` values (`isValidScalarID` permits strings, `int64` integers, or `null`).
- Missing or blank `method` (`-32600`).

If the optional `Mcp-Method` header disagrees with the parsed `msg.Method`, `handleMCP` returns HTTP `400` with `-32600` (`"Mcp-Method header mismatch with JSON-RPC body"`, [`http.go#L112-L116`](../../internal/ingress/http.go#L112-L116)). Once validated, `r.Header.Del("Authorization")` removes the inbound credential unconditionally ([`http.go#L119`](../../internal/ingress/http.go#L119)).

### 5. Client-bound MCP session lifecycle

[`http.go#L121-L136`](../../internal/ingress/http.go#L121-L136) and [`mintSession` / `validateSession`](../../internal/ingress/http.go#L167-L200) bind MCP session identifiers directly to the authenticated `clientID`:
- **`initialize`:** Mints a 16-byte random hex `Mcp-Session-Id` response header (`sessionIdleTTL = 30m`, reaping expired entries under `sessMu`).
- **Non-empty `Mcp-Session-Id`:** Must exist in `h.sessions`, belong to the same `clientID`, and be within the 30-minute idle TTL; cross-client or expired sessions fail with HTTP `404 Not Found` (`-32001` `"unknown or unauthorized Mcp-Session-Id"`).
- **Missing `Mcp-Session-Id`:** Fails with HTTP `400` (`-32600`) when `server.require_session_id: true`; otherwise falls back to `"default:" + clientID`.

### 6. W3C `Traceparent` & idempotency propagation

[`parseOrMintTrace`](../../internal/ingress/http.go#L202-L217) preserves valid W3C `Traceparent` trace IDs while minting a fresh 16-hex `spanID` per request (or a full random 32-hex trace ID when absent/malformed), echoes the resulting `Traceparent` header on the response, and stores `SessionID`, `TraceID`, `SpanID`, `TraceParent`, and optional `X-Idempotency-Key` in `ctx` via `core.WithRequestMeta` ([`http.go#L138-L147`](../../internal/ingress/http.go#L138-L147)).

### 7. Multiplexer dispatch & status mapping

[`http.go#L149-L165`](../../internal/ingress/http.go#L149-L165) delegates to `h.mux.HandleMessage`:
- Unexpected internal `error` → HTTP `500` with `-32603`.
- Notification (`resp == nil`) → HTTP `202 Accepted` with empty body.
- JSON-RPC result or protocol error → HTTP `200 OK` (`Content-Type: application/json`, HTML escaping disabled).

## See also

- [HTTP API reference](../reference/http-api.md) — wire payloads and curl examples.
- [Multiplexer](multiplexer.md) — downstream dispatch using `core.RequestMeta`.
- [Error codes](../reference/errors.md) — complete HTTP and JSON-RPC error mapping.
