---
type: how-to
title: Connect an agent
description: Point OpenCode, Claude, or a custom MCP client at Outpost — initialize handshake, session headers, bearer auth, and namespaced tool calls.
tags: [guide, mcp, clients, opencode, claude]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-97e6b817dd8b91e2312a2551
    resource: repo://internal/ingress/doc.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-5077c4f3702f08ce3e7ac36d
    resource: repo://internal/multiplexer/doc.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Connect an agent

Any MCP client that speaks **Streamable HTTP** can connect to Outpost. Point it at the single endpoint `http://127.0.0.1:30000/mcp` (your configured `server.listen`), give it a client bearer token issued by `outpost client add`, and it will discover one merged tool list from all upstreams.

## The handshake, by hand

```bash
export TOKEN=op_live_...          # from: outpost client add <id> --policy <profile>
export MCP=http://127.0.0.1:30000/mcp

# 1. initialize — capture the Mcp-Session-Id response header
curl -sSi "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

# 2. tools/list with the session header
curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: <sid>" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

# 3. tools/call — names are <upstream>__<tool>
curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: <sid>" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"fs__read_file","arguments":{"path":"/tmp/workspace/x.txt"}}}'
```

Rules your client must live with:

- **Sessions are client-bound.** `initialize` mints a random `Mcp-Session-Id` (30-minute idle TTL); presenting another client's session returns `404`-style JSON-RPC errors, duplicate `Mcp-Session-Id` headers are rejected, and `server.require_session_id: true` makes the header mandatory (`400` when missing).
- **One tool list, namespaced names.** Tool names always look like `<upstream>__<tool>`; Outpost strips the prefix before dispatching upstream. Tools your policy forbids are not listed at all.
- **Notifications get `202`.** Requests without an `id` return `202 Accepted`; only `notifications/roots/list_changed` and `notifications/progress` are broadcast upstream.
- **Optionally**, send `X-Idempotency-Key` for safe write retries and `traceparent` for W3C trace propagation; an `Mcp-Method` header, if sent, must match the JSON-RPC method (`400` otherwise).

## Configuring a real client

For a Streamable-HTTP MCP client (OpenCode, Claude Code, or your own), the shape is always: server URL `http://127.0.0.1:30000/mcp`, header `Authorization: Bearer <token>`. Keep the token out of committed config — reference your shell environment instead. Downstream OAuth/dynamic client registration is intentionally **not** supported: tokens are issued by the operator with `outpost client add`.

## What to expect back

- Only the `tools` capability is advertised (`listChanged: false`, protocol `2024-11-05`); unsupported methods return `-32601`, and there is no `GET /mcp` SSE stream (`405`).
- Calls can pause for a human: `ask` policies, elevated sessions, and destructive tiers suspend until someone approves — the agent simply waits (default HITL timeout 120 s, then `-32013`).
- Denials are JSON-RPC errors in the `-32001…-32015` range with scrubbed reasons; see [Errors and limits](../reference/errors-and-limits.md) for the full table.
- Upstream server-initiated requests (sampling/elicitation) are never forwarded to your client; they are rejected at the gateway (`-32015`).

Full wire contract: [HTTP API](../reference/http-api.md). Getting a token: [Clients and policies](clients-and-policies.md).
