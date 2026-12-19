---
type: how-to
title: Operations and reloads
description: Serve, check status, run under systemd, and apply changes with the reload-vs-restart matrix.
tags: [guide, operations, systemd, reload]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-8d0ba39c37b2b73f1236a919
    resource: repo://deploy/systemd/outpost.service
  - id: openwiki-source-f2dfa02964b3dd2757436dbe
    resource: repo://internal/cli/doc.go
  - id: openwiki-source-2601fd515d7b08e08c7b4732
    resource: repo://internal/daemon/controller.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Operations and reloads

```bash
outpost serve                          # foreground daemon (MCP listener + control socket + optional UI)
outpost status                         # live daemon/upstream health via admin.sock
outpost reload                         # hot-reload config + vault (same path as SIGHUP)
systemctl --user reload outpost.service  # unit ExecReload sends SIGHUP
```

The daemon binds its TCP listener **before** launching eager upstreams, handles `SIGINT`/`SIGTERM` with graceful shutdown (stop upstreams, drain and close the audit logger, close the control server), and listens for `SIGHUP` the whole time. Config-mutating CLI commands (`upstream add`, `client rotate`, `policy rule add`, …) save atomically and then live-reload a reachable daemon automatically — pass `--no-reload` to batch changes and reload once yourself. Reload outcomes are audited as admin events on both success and failure.

## The reload matrix

| Change | `reload` / `SIGHUP` | Restart upstream | Restart daemon |
|---|---|---|---|
| Policy rules, clients, DLP, rate limits, taint | ✅ live | — | — |
| Add/remove an upstream entry | ✅ live | — | — |
| Upstream command, args, env, sandbox binds/limits | — | ✅ `outpost upstream restart <name>` | — |
| Vault secret values | ✅ for DLP/broker/HITL/token resolution | ✅ for process env/headers | — |
| OAuth structural fields (token URL, client ID, resource, scopes) | Cached tokens flushed | ✅ (snapshotted per transport) | — |
| `server.listen`, `server.admin_socket`, `server.ui_listen` | Warns on stderr, keeps running values | — | ✅ |
| `security.tofu`, `security.detector`, audit/vault paths | — | — | ✅ |

Reload is atomic-under-lock and all-or-nothing: new config loads and passes strict-audit checks (when `security.strict_audit_boot` is on) before anything swaps, so a bad edit leaves the previous configuration running and records the failure in the audit log. On success it refreshes the DLP vault matcher, HITL and broker vault handles, invalidates the discovery/compiler registry (tools recompile under new posture), and reloads the supervisor — all without dropping listeners or in-flight sessions.

## Checking health

```bash
outpost status                 # daemon + per-upstream state (stopped/connecting/healthy/degraded/failed)
outpost upstream ls            # configured vs live state
outpost session ls             # risk scores per session
outpost doctor --strict        # static config audit (host, config, detector, security)
outpost audit tail -f          # live verdict stream
```

Upstream states: `stopped → connecting → healthy`, with `degraded`/`failed` on crash loops; the supervisor circuit-breaks after `max_restarts` (default 5) inside `restart_window` (default 1m) until an operator runs `upstream start|restart`. On-demand upstreams idle-reap per their `idle_timeout`.

## systemd notes

The user unit (`make service-install` or installer `--with-systemd`) runs `outpost serve` with `UMask=0077`, `Restart=on-failure` (2 s), `TimeoutStopSec=15s`, and `ExecReload=/bin/kill -HUP $MAINPID`. Enable lingering (`loginctl enable-linger "$USER"`) on headless hosts so the service survives logout.

See [Configuration and state](../architecture/configuration-and-state.md) for file layout and [Troubleshooting](troubleshooting.md) when `status` reports trouble.
