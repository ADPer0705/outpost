---
type: component
title: Control plane
description: Unix domain socket HTTP management server, 15-method Controller daemon seam, typed control.Client with path escaping, 64 KiB body caps, and NDJSON audit tailing.
tags: [control-plane, unix-socket, api, cli, admin]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-2d9891d1b660dae261c1e640
    resource: repo://internal/cli/approvals.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-f44b58c0627cf352e3d8261a
    resource: repo://internal/cli/session.go
  - id: openwiki-source-821021de1d694925fbe87ac3
    resource: repo://internal/cli/tofu.go
  - id: openwiki-source-f1f42d695174406b7d54c537
    resource: repo://internal/control/client.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Control plane

`internal/control` provides the local administration HTTP API over a Unix domain socket (`admin.sock`). The daemon exposes live upstream management, hot configuration reload, NDJSON audit tailing, TOFU quarantine control, HITL approval decisions, and session risk inspection/reset exclusively through this interface.

## Authentication and socket hardening

[`Server.Start`](../../internal/control/server.go#L69-L97) enforces security purely through filesystem permissions and atomic liveness probing:

1. Creates parent directories with mode `0700`.
2. Dials any existing socket path with a `200ms` timeout; if an active daemon answers, startup aborts with `another outpost daemon is already listening on <path>`.
3. Removes stale socket files, binds `unix` listener, sets socket permissions to `0600` (`chmod`), and serves requests over standard Go `net/http` (`ReadHeaderTimeout: 5s`).
4. [`Server.Shutdown`](../../internal/control/server.go#L99-L103) performs graceful HTTP shutdown and removes the socket file.

## HTTP routes and Controller seam

[`control.Controller`](../../internal/control/server.go#L18-L34) defines a 15-method interface implemented structurally by [`daemon.Daemon`](../../internal/daemon/daemon.go#L295-L448) so `internal/control` never imports `internal/daemon`. [`NewServer`](../../internal/control/server.go#L43-L67) wires eleven routes across those methods:

| Route | Handler / Behavior | Source |
| --- | --- | --- |
| `GET /v1/status` | Returns `DaemonStatus` (version, PID, uptime, listen/socket paths, upstream snapshots) | [server.go#L105-L107](../../internal/control/server.go#L105-L107) |
| `GET /v1/upstreams` | Returns sorted `[]UpstreamStatus` | [server.go#L109-L111](../../internal/control/server.go#L109-L111) |
| `POST /v1/upstreams/{name}/{action}` | Runs `start`, `stop`, or `restart` on named upstream (`400` on unknown action/upstream) | [server.go#L113-L135](../../internal/control/server.go#L113-L135) |
| `POST /v1/reload` | Reloads config YAML, vault secrets, DLP matcher, HITL/OAuth vault refs, and supervisor | [server.go#L137-L143](../../internal/control/server.go#L137-L143) |
| `GET /v1/audit/tail` | Streams `application/x-ndjson` history (`lines`, default `20`) and live events (`follow=true\|1`) | [server.go#L145-L189](../../internal/control/server.go#L145-L189) |
| `GET /v1/tofu` | Returns all recorded `TOFUPin` manifests and quarantine reasons | [server.go#L191-L193](../../internal/control/server.go#L191-L193) |
| `POST /v1/tofu/{action}` | Applies `approve`, `revoke`, or `reset` (`64 KiB` JSON body cap via `http.MaxBytesReader`) | [server.go#L195-L221](../../internal/control/server.go#L195-L221) |
| `GET /v1/approvals` | Lists all pending HITL approvals (`PendingApprovalView`) | [server.go#L223-L225](../../internal/control/server.go#L223-L225) |
| `POST /v1/approvals/{id}/decide` | Approves or rejects a suspended call with optional TOTP (`64 KiB` body cap) | [server.go#L227-L240](../../internal/control/server.go#L227-L240) |
| `GET /v1/sessions` | Lists active session FSM states, taint flags, and risk scores | [server.go#L242-L244](../../internal/control/server.go#L242-L244) |
| `POST /v1/sessions/{id}/reset` | Clears taint and risk posture (`404` if session ID unknown) | [server.go#L246-L253](../../internal/control/server.go#L246-L253) |

Data transfer structs live in [`internal/control/types.go`](../../internal/control/types.go#L1-L96).

## Typed CLI client

[`control.Client`](../../internal/control/client.go#L18-L189) connects over Unix domain sockets via custom `http.Transport.DialContext` under the synthetic host `http://outpost.local`:

- Unary JSON calls share [`doJSON`](../../internal/control/client.go#L67-L101) with a `10s` client timeout, properly omitting the request body when `body == nil` and surfacing socket dial failures with `(is outpost serve running?)`.
- Path segments for `UpstreamAction`, `DecideApproval`, and `ResetSession` are sanitized with `url.PathEscape` ([`client.go#L59-L61`](../../internal/control/client.go#L59-L61), [`#L131-L149`](../../internal/control/client.go#L131-L149)).
- [`StreamAudit`](../../internal/control/client.go#L151-L189) uses a timeout-free client bound to the caller's `ctx` so long-lived `outpost audit tail -f` sessions do not time out.

## CLI command split

Across the Cobra command tree in [`internal/cli/root.go#L50-L72`](../../internal/cli/root.go#L50-L72):
- **Control-socket commands:** `status`, `upstream` (`ls`/`start`/`stop`/`restart`), `reload`, `audit tail`, `approvals ls`, `approve`, `deny` ([`approvals.go`](../../internal/cli/approvals.go#L11-L91)), and `session` (`ls`/`reset`) ([`session.go`](../../internal/cli/session.go#L10-L59)).
- **Live-first with offline store fallback:** `tofu` (`ls`/`trust`/`revoke`/`reset`) tries the live control socket first and opens `tofu.json` directly on disk if no daemon is running ([`cli/tofu.go#L43-L102`](../../internal/cli/tofu.go#L43-L102)).
- **Pure local/offline commands:** `init`, `doctor`, `audit-config`, `audit verify`, `client`, `secret`, `policy`, `totp init`, `models`, `version`, and hidden `__sandbox-exec`.

## See also

- [HTTP API reference](../reference/http-api.md) — request/response payloads and `curl --unix-socket` examples.
- [CLI reference](../reference/cli.md) — flags and human/JSON formatting.
- [Daemon overview](../architecture/overview.md) — how `daemon.Daemon` implements `Controller`.
