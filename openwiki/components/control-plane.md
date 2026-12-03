---
type: component
title: Control Plane
description: Unix domain socket HTTP management server with SO_PEERCRED peer verification, 15-method Controller daemon seam, typed control.Client with path escaping, 64 KiB body caps, and NDJSON audit tailing.
tags: [control-plane, unix-socket, api, cli, admin]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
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
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Control Plane

`internal/control` provides the local administration HTTP API over a Unix domain socket (`admin.sock`). The daemon exposes live upstream management, hot configuration reload, NDJSON audit tailing, TOFU quarantine control, HITL approval decisions, and session risk inspection/reset exclusively through this interface.

## Authentication and socket hardening

[`Server.Start`](../../internal/control/server.go#L126-L192) enforces security through filesystem permissions, directory ownership checks, atomic liveness probing, and kernel peer-credential verification:

1. Creates parent directories with mode `0700` and validates via [`validateSocketDir`](../../internal/control/server.go#L460-L484) that the directory is owned by the current UID with `0700` permissions (rejecting shared directories).
2. Inspects any existing path with `os.Lstat` (refusing non-socket files or symlinks) and dials any existing socket path with a `200ms` timeout; if an active daemon answers, startup aborts with `another outpost daemon is already listening on <path>`.
3. Removes stale socket files, binds the `unix` listener, sets socket permissions to `0600` (`chmod`), wraps accepted connections with [`peerCredListener`](../../internal/control/server.go#L486-L523) to verify `SO_PEERCRED` peer UID matches the daemon UID, and serves requests over standard Go `net/http` (`ReadHeaderTimeout: 5s`).
4. [`Server.Shutdown`](../../internal/control/server.go#L201-L234) closes an internal shutdown signal channel (so active `audit/tail?follow=true` streams exit promptly), performs graceful HTTP shutdown, and unlinks the socket file only if this `Server` bound it.

## HTTP routes and Controller seam

[`control.Controller`](../../internal/control/server.go#L26-L61) defines a 15-method interface implemented structurally by [`daemon.Daemon`](../../internal/daemon/daemon.go#L405-L650) so `internal/control` never imports `internal/daemon`. [`NewServer`](../../internal/control/server.go#L91-L115) wires eleven routes across those methods:

| Route | Handler / Behavior | Source |
| --- | --- | --- |
| `GET /v1/status` | Returns `DaemonStatus` (version, PID, uptime, listen/socket paths, upstream snapshots) | [server.go#L236-L242](../../internal/control/server.go#L236-L242) |
| `GET /v1/upstreams` | Returns sorted `[]UpstreamStatus` | [server.go#L244-L250](../../internal/control/server.go#L244-L250) |
| `POST /v1/upstreams/{name}/{action}` | Runs `start`, `stop`, or `restart` on named upstream (`400` on unknown action/upstream) | [server.go#L252-L274](../../internal/control/server.go#L252-L274) |
| `POST /v1/reload` | Reloads config YAML, vault secrets, DLP matcher, HITL/OAuth vault refs, discovery caches, and supervisor | [server.go#L276-L282](../../internal/control/server.go#L276-L282) |
| `GET /v1/audit/tail` | Streams `application/x-ndjson` history (`lines`, default `20`) and live events (`follow=true\|1`) | [server.go#L284-L335](../../internal/control/server.go#L284-L335) |
| `GET /v1/tofu` | Returns all recorded `TOFUPin` manifests and quarantine reasons | [server.go#L337-L343](../../internal/control/server.go#L337-L343) |
| `POST /v1/tofu/{action}` | Applies `approve`, `revoke`, or `reset` (`64 KiB` JSON body cap via `http.MaxBytesReader`) | [server.go#L345-L382](../../internal/control/server.go#L345-L382) |
| `GET /v1/approvals` | Lists all pending HITL approvals (`PendingApprovalView`) | [server.go#L384-L390](../../internal/control/server.go#L384-L390) |
| `POST /v1/approvals/{id}/decide` | Approves or rejects a suspended call with optional TOTP (`64 KiB` body cap) | [server.go#L392-L404](../../internal/control/server.go#L392-L404) |
| `GET /v1/sessions` | Lists active session FSM states, taint flags, and risk scores | [server.go#L406-L412](../../internal/control/server.go#L406-L412) |
| `POST /v1/sessions/{id}/reset` | Clears taint and risk posture (`404` if session ID unknown, `503` if unavailable) | [server.go#L414-L425](../../internal/control/server.go#L414-L425) |

Data transfer structs live in [`internal/control/types.go`](../../internal/control/types.go#L1-L154).

## Typed CLI client

[`control.Client`](../../internal/control/client.go#L33-L319) connects over Unix domain sockets via custom `http.Transport.DialContext` under the synthetic host `http://outpost.local`:

- Unary JSON calls share `doJSON` / `doJSONWithTimeout` ([`client.go#L117-L163`](../../internal/control/client.go#L117-L163)), disabling HTTP redirects, enforcing a `10s` per-request timeout (`defaultRPCTimeout`) for standard unary RPCs and `60s` (`lifecycleRPCTimeout`) for `UpstreamAction` and `Reload`, and surfacing socket dial failures with `(is outpost serve running?)`.
- Path segments for `UpstreamAction`, `DecideApproval`, and `ResetSession` are escaped with `url.PathEscape` ([`client.go#L106`](../../internal/control/client.go#L106), [`#L219`](../../internal/control/client.go#L219), [`#L244`](../../internal/control/client.go#L244)).
- [`StreamAudit`](../../internal/control/client.go#L248-L300) uses an untimed client bound to the caller's `ctx` with a 4 MiB scanner buffer so long-lived `outpost audit tail -f` sessions do not time out.

## CLI command split

Across the Cobra command tree in [`internal/cli/root.go#L83-L153`](../../internal/cli/root.go#L83-L153):
- **Control-socket commands:** `status`, `upstream` (`ls`/`start`/`stop`/`restart`), `reload`, `audit tail`, `approvals ls`, `approve`, `deny` ([`approvals.go`](../../internal/cli/approvals.go)), and `session` (`ls`/`reset`) ([`session.go`](../../internal/cli/session.go)).
- **Live-first with offline store fallback:** `tofu` (`ls`/`trust`/`revoke`/`reset`) tries the live control socket first and opens `tofu.json` directly on disk if the daemon socket is unreachable (unless `--socket` was explicitly passed) ([`cli/tofu.go`](../../internal/cli/tofu.go#L84-L109)).
- **Pure local/offline commands:** `init`, `doctor`, `preflight`, `audit verify`, `client`, `secret`, `policy`, `totp init`, `models`, `version`, and hidden `__sandbox-exec`.

## See also

- [HTTP API reference](../reference/http-api.md) — request/response payloads and `curl --unix-socket` examples.
- [CLI reference](../reference/cli.md) — flags and human/JSON formatting.
- [Daemon overview](../architecture/overview.md) — how `daemon.Daemon` implements `Controller`.
