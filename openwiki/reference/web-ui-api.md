---
type: reference
title: Web UI API
description: HTTP /api/* reference for the embedded loopback UI — auth, CSRF, and route groups for every admin surface.
tags: [reference, web-ui-api, http]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-14efe9837187e5cc852ed5c0
    resource: repo://internal/admin/access.go
  - id: openwiki-source-5d3e77d8390c61cdc64013d9
    resource: repo://internal/admin/service.go
  - id: openwiki-source-862d201b8158fc59090a86b7
    resource: repo://internal/ui/auth.go
  - id: openwiki-source-8c0fd0c7ec2e3c6d52a67a30
    resource: repo://internal/ui/handlers.go
  - id: openwiki-source-f4584b15e803db7e19d9a7da
    resource: repo://internal/ui/server.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Web UI API

Base: the loopback UI listener (`outpost ui` or `serve --ui`). All routes are JSON; unknown `/api/*` paths return the API 404 handler (never the SPA), and `/` serves the embedded SPA. Every handler is fronted by security headers, a Host/Origin guard, and session+CSRF middleware (auth exchange is the only unauthenticated mutating route).

## Auth

| Route | Behavior |
|---|---|
| `POST /api/auth/exchange` | `{token}` from the `/#bootstrap=<64-hex>` URL fragment → single-use bootstrap exchange; sets `HttpOnly; SameSite=Strict` `outpost_ui_session` cookie and returns `{"authenticated": true, "csrf_token": "<token>"}`. Replays and expired tokens fail. |
| `GET /api/auth/session` | Current session + CSRF token. |
| `POST /api/auth/logout` | Revoke session (CSRF required). |

Mutations require header `X-Outpost-CSRF: <token from exchange/session>`. Bootstrap tokens: 32 CSPRNG bytes, 5-min TTL, single-use, max 64 outstanding. Sessions: 12 h sliding idle TTL. Creation endpoints (`POST /api/upstreams`, `POST /api/policies`, `POST /api/policies/{name}/rules`, `POST /api/clients`) return `201 Created`.

## Route groups

| Group | Routes |
|---|---|
| Overview / lifecycle | `GET /api/overview`, `POST /api/reload`, `POST /api/init` |
| Approvals & TOTP | `GET /api/approvals`, `POST /api/approvals/{id}/decide`, `GET /api/totp/status`, `POST /api/totp/init` |
| Audit & sessions | `GET /api/audit/stream` (NDJSON stream, `application/x-ndjson`, sets `X-Outpost-Stream-Mode: live\|offline`), `POST /api/audit/verify`, `GET /api/sessions`, `POST /api/sessions/{id}/reset` |
| Upstreams | `GET/POST /api/upstreams`, `PUT/DELETE /api/upstreams/{name}`, `POST /api/upstreams/{name}/{action}` (`start\|stop\|restart`) |
| Tools & TOFU | `GET /api/tofu`, `GET /api/tools`, `POST /api/tofu/{action}` (`approve\|revoke\|reset`) |
| Policies | `GET/POST /api/policies`, `PUT/DELETE /api/policies/{name}`, `POST /api/policies/{name}/rules`, `PUT /api/policies/{name}/rules/reorder`, `PUT/DELETE /api/policies/{name}/rules/{index}`, `POST /api/policies/check` |
| Clients | `GET/POST /api/clients`, `PUT /api/clients/{id}`, `POST /api/clients/{id}/rotate`, `DELETE /api/clients/{id}` |
| Secrets | `GET /api/secrets` (names/refs + referencing upstreams only), `PUT /api/secrets/{name}`, `DELETE /api/secrets/{name}` |
| Doctor | `GET /api/doctor`, `POST /api/doctor/scan-mcp`, `POST/DELETE /api/doctor/waivers` |
| Model | `GET /api/model`, `POST /api/model/pull` (NDJSON progress stream) |
| Config | `GET /api/config`, `POST /api/config/validate-raw`, `PUT /api/config/settings`, `PUT /api/config/raw` |

## Conventions

- Handlers delegate to `admin.Service` — the same code paths as the CLI, including strict-boot gating on mutations and `reloaded` reporting in mutation results.
- Secret values are **write-only over the API**: list/get surfaces expose names, `secret://` refs, and which upstreams reference them, never plaintext.
- Errors are JSON `{"error": …}` with mapped statuses (400 validation, 401/403 auth/CSRF, 404 unknown, 413 oversized, 422 unprocessable, 500/503 subsystem errors).
- Request bodies are size-capped; base64/binary-ish fields are rejected where the domain forbids them (e.g. NUL-containing values in OAuth-adjacent flows).

See [Web UI guide](../guides/web-ui.md) for the operator flow and [Identity and access](../security/identity-and-access.md) for the auth model.
