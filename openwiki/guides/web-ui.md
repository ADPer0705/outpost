---
type: how-to
title: Web UI
description: Use the embedded loopback Web UI — bootstrap-token sign-in, session/CSRF model, and what each page does versus the CLI.
tags: [guide, web-ui, admin, loopback]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-624bec8caa72beb0cfc3a9ff
    resource: repo://internal/cli/serve.go
  - id: openwiki-source-7991447e921cc291d787f543
    resource: repo://internal/cli/ui.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-862d201b8158fc59090a86b7
    resource: repo://internal/ui/auth.go
  - id: openwiki-source-f9dcd5fc67aad5504c987231
    resource: repo://internal/ui/middleware.go
  - id: openwiki-source-f4584b15e803db7e19d9a7da
    resource: repo://internal/ui/server.go
  - id: openwiki-source-caf467467bf23d93e1e0e4d0
    resource: repo://web/embed.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Web UI

Outpost ships an embedded, loopback-only web UI (React SPA served from the single binary) for operators who prefer browsing to CLI. It is **not** a remote admin panel: the listen address must be loopback (`127.0.0.1`, `::1`, or `localhost`), validation rejects everything else, and authentication is a local bootstrap ritual rather than a password.

## Start it

Two ways to get the same server:

```bash
outpost ui                                     # standalone UI on ephemeral 127.0.0.1:0 (live or offline)
outpost ui --listen 127.0.0.1:30001 --no-open  # pin a specific loopback port (example)

outpost serve --ui                             # embedded in the daemon (uses server.ui_listen if set)
outpost serve --ui-listen 127.0.0.1:30001      # implies --ui (example port)
```

With the daemon, `server.ui_listen` in config also enables it (empty → ephemeral `127.0.0.1:0`); the daemon logs a `ui_listening` event with the bound address and bootstrap URL. Changing `server.ui_listen` at reload warns and keeps the running listener — restart to move it. `outpost ui` prints the bootstrap URL (and opens your browser unless `--no-open`), and with `--json` emits `{"event":"listening","url":…,"listen_addr":…}`.

## Authentication: bootstrap token → session → CSRF

There are no UI passwords. The bootstrap token travels in the URL fragment (`/#bootstrap=<64-hex>`), so browsers never send it in HTTP requests, server logs, or `Referer` headers:

```mermaid
sequenceDiagram
    participant CLI as outpost ui / serve --ui
    participant Browser
    participant UI as internal/ui (127.0.0.1)

    CLI-->>Browser: Open http://127.0.0.1:<port>/#bootstrap=<64-hex>
    Browser->>UI: POST /api/auth/exchange {token}
    Note over Browser: Fragment stripped via history.replaceState
    UI-->>Browser: Set-Cookie outpost_ui_session (HttpOnly, SameSite=Strict) + csrf_token
    Browser->>UI: Mutating /api/* + X-Outpost-CSRF header
```

1. The CLI/daemon mints a **single-use bootstrap token**: 32 CSPRNG bytes (64 hex chars), valid **5 minutes**, at most 64 outstanding.
2. Opening the bootstrap URL exchanges it (`POST /api/auth/exchange`) for an **HttpOnly `outpost_ui_session` cookie** plus a per-session CSRF token. Replaying or expiring a token fails.
3. Sessions idle-expire after **12 hours** (sliding). Every `/api/*` mutation must carry the custom `X-Outpost-CSRF` header and `Content-Type: application/json`; the server also applies exact `Host`/`Origin`/`Sec-Fetch-Site` guards and security headers (CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`) on all responses.

> [!WARNING]
> Treat the bootstrap URL like a live credential while it is valid: anyone holding it within 5 minutes can exchange it for an operator session.

## What you can do there

The SPA mirrors the CLI through the shared `admin.Service`, so behavior (including strict-boot gating and auto-reload reporting) matches:

| Workspace | Route | Covers |
| --- | --- | --- |
| Overview | `/` | Daemon/upstream health, active sessions & risk FSM reset, pending-approval alert banner, and first-run `outpost init` when unconfigured |
| Approvals | `/approvals` | Pending HITL inbox (3-line risk summary, TTL bar, inline 6-digit TOTP) and TOTP setup with local SVG QR code |
| Audit | `/audit` | Live NDJSON event stream (pause/resume, filters, trace drawer) and offline Ed25519 chain verification |
| Upstreams | `/upstreams` | Add/edit/delete upstreams (full `stdio`/HTTP/sandbox/TLS/OAuth config), `start`/`stop`/`restart`, and TOFU & compiled tools view |
| Access | `/access` | Policies (ordered rule editor + dry-run simulator), clients (mint/rotate/revoke tokens), and write-only vault (names/refs only) |
| System | `/system` | Doctor scans, scoped waivers & external `mcp.json` scanner, structured settings + model status/pull, and validated raw YAML editor |

Every mutation reports whether it live-reloaded the daemon, exactly like the CLI's `reloaded: true|false`.

## Build notes

`make build` runs `npm --prefix web ci` + Vite build and embeds `web/dist` into the binary; `make dev-ui` runs the Vite dev server for frontend work. Without a Node build, `go build` still succeeds and the UI serves a fallback stub page. API contract: [Web UI API](../reference/web-ui-api.md); auth model: [Identity and access](../security/identity-and-access.md).
