---
type: component
title: Control plane
description: The unix-socket HTTP API that lets the CLI inspect status, start/stop/restart upstreams, reload configuration and stream the audit trail, including its security model and client implementation.
tags: [control-plane, unix-socket, http-api, cli, ipc]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-37a23f67bbfef69e23365709
    resource: repo://internal/cli/status.go
  - id: openwiki-source-f1f42d695174406b7d54c537
    resource: repo://internal/control/client.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Control plane

Outpost exposes a second HTTP server on a Unix domain socket. It is the only way to observe
or mutate a *running* daemon; everything else in the CLI either reads configuration from
disk or talks to this socket.

## Socket lifecycle

`control.Server.Start`
([`server.go`](../../internal/control/server.go)):

1. `MkdirAll(filepath.Dir(socket), 0700)`.
2. Dial the socket with a 200 ms timeout. If the dial succeeds, another daemon is alive and
   `Start` returns
   `another outpost daemon is already listening on <path>`. `daemon.Run` propagates this,
   so the second process exits non-zero.
3. Remove whatever file is at the path (stale socket from a crashed process).
4. `net.Listen("unix", path)`.
5. `Chmod(path, 0600)`.
6. Serve in a goroutine; serve errors other than `http.ErrServerClosed` are printed to
   stderr and otherwise ignored.

`Shutdown` stops the HTTP server and removes the socket file. If the process is killed with
`SIGKILL`, the file remains and step 2's dial fails, so the next start cleans it up.

## Routes

All responses are `application/json` except the audit tail.

| Method | Path | Handler | Success body |
| --- | --- | --- | --- |
| GET | `/v1/status` | `handleStatus` | `DaemonStatus` |
| GET | `/v1/upstreams` | `handleUpstreams` | `[]UpstreamStatus` |
| POST | `/v1/upstreams/{name}/{action}` | `handleUpstreamAction` | `{"status":"ok","upstream":…,"action":…}` |
| POST | `/v1/reload` | `handleReload` | `{"status":"reloaded"}` |
| GET | `/v1/audit/tail` | `handleAuditTail` | NDJSON stream |

There is no authentication, no authorization, no CSRF token and no API versioning beyond the
`/v1` prefix. Access control is entirely filesystem permissions.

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
      "name": "github",
      "transport": "stdio",
      "state": "HEALTHY",
      "pid": 48244,
      "tool_count": 17,
      "restart_count": 0,
      "last_healthy_at": "2026-11-18T16:01:02.114Z"
    }
  ]
}
```

`version` is the build version passed into `daemon.New`, not the config version.
`uptime_sec` is truncated to whole seconds. `tool_count` reflects the last successful
`tools/list` for that upstream and is reset to 0 when the upstream is stopped.

### GET /v1/upstreams

The same `upstreams` array as above, at the top level. Names are sorted.

### POST /v1/upstreams/{name}/{action}

`action` must be `start`, `stop` or `restart`; anything else returns HTTP 400 with
`{"error":"unknown action: <action>"}`.

Operations map to `Controller` methods:

| Action | Method | Behavior |
| --- | --- | --- |
| `start` | `StartUpstream` | no-op if already healthy or connecting; clears failure history if `FAILED` |
| `stop` | `StopUpstream` | sets intentional so the exit watcher does not restart |
| `restart` | `RestartUpstream` | stop, increment restart count, clear failure history, start |

Any error returns HTTP 400 with `{"error":"<message>"}`. Notably, starting an unknown name
returns `unknown upstream "<name>"` and a `FAILED` upstream can be restarted this way.

### POST /v1/reload

Calls `Controller.Reload`. Success returns `{"status":"reloaded"}`; failure returns HTTP 500
with `{"error":"<message>"}`. This is the same code path as `SIGHUP`.

### GET /v1/audit/tail

Query parameters:

| Parameter | Default | Parsing |
| --- | --- | --- |
| `lines` | 20 | `strconv.Atoi`; non-numeric or negative falls back to 20 |
| `follow` | false | true for `true` or `1` |

Response headers are `Content-Type: application/x-ndjson`, status 200, and the handler writes
history, flushes, then streams live events until the client disconnects or the subscription
closes. See [Audit and telemetry](audit-and-telemetry.md) for the event schema.

There is no `Last-Event-ID`, no cursor and no filtering by verdict, client or upstream.

## Controller seam

```go
type Controller interface {
    Status() DaemonStatus
    Upstreams() []UpstreamStatus
    StartUpstream(ctx context.Context, name string) error
    StopUpstream(name string) error
    RestartUpstream(ctx context.Context, name string) error
    Reload() error
    SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func())
}
```

`daemon.Daemon` satisfies it structurally; `control` never imports `daemon`. This is the
place to add a new control operation: extend the interface, implement it on `Daemon`, and
register a route in `NewServer`.

## Client

`control.NewClient(socketPath)` builds an `http.Client` whose `DialContext` always dials the
Unix socket, ignoring the URL host. Requests use the synthetic base
`http://outpost.local`. The normal client has a 10-second timeout; `StreamAudit` builds a
separate client without a timeout so a follow stream can stay open indefinitely.

Error messages are deliberately actionable:

```
connect to daemon (/run/user/1000/outpost/admin.sock): dial unix …: connect: no such file or directory (is `outpost serve` running?)
```

HTTP 4xx/5xx responses are decoded as `{"error": "..."}` and surfaced verbatim; a
non-JSON error body produces `control plane returned HTTP <code>`.

### Path construction caveat

`UpstreamAction` interpolates the name and action directly:

```go
fmt.Sprintf("/v1/upstreams/%s/%s", name, action)
```

There is no `url.PathEscape`. An upstream name containing `/` produces a path with extra
segments, which will not match the registered pattern and returns the mux's 404. Upstream
names are map keys from YAML, so keep them to letters, digits, `-`, `_` and `.`.

## Which CLI commands use the socket

| Command | Transport |
| --- | --- |
| `outpost status` | `GET /v1/status` |
| `outpost upstream ls` | `GET /v1/upstreams` |
| `outpost upstream start/stop/restart` | `POST /v1/upstreams/{name}/{action}` |
| `outpost reload` | `POST /v1/reload` |
| `outpost audit tail` | `GET /v1/audit/tail` |
| `outpost init`, `client`, `secret`, `policy`, `doctor`, `version` | config/vault files only |

Because `--socket` has a default, two daemons started with different `--socket` values are
independent and only reachable with the matching flag.

## Security model

- The socket is created with mode `0600` inside a directory created with `0700`, so only the
  owning user (and root) can connect.
- There is no peer credential check beyond filesystem permissions.
- Anyone who can connect can stop every upstream, force restarts and trigger reloads. This
  is an operator interface, not an agent interface.
- The control plane is never exposed on TCP. Binding it to a network socket would require
  code changes plus authentication.
- Audit events streamed over the socket include client IDs and tool names, which may be
  sensitive; the same data is already in the audit file with mode `0600`.

## Failure behavior

| Condition | Result |
| --- | --- |
| daemon not running | CLI error including the socket path and the "is `outpost serve` running?" hint |
| stale socket file | daemon removes and rebinds on start |
| second daemon, same socket | start fails with "another outpost daemon is already listening" |
| unknown action | HTTP 400 `unknown action: …` |
| unknown upstream | HTTP 400 `unknown upstream "…"` |
| reload parse error | HTTP 500 with the YAML error text |
| slow audit consumer | frames dropped for that subscriber; handler keeps running |

## See also

- [HTTP API reference](../reference/http-api.md) — schemas for every route.
- [Audit and telemetry](audit-and-telemetry.md) — the event format.
- [Operations guide](../guides/operations.md) — day-two usage.
