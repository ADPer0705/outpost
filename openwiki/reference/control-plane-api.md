---
type: reference
title: Control plane API
description: HTTP-over-Unix-socket /v1/* reference used by the CLI — routes, payloads, limits, and socket security.
tags: [reference, control-plane, unix-socket, api]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-0594ae366e5d177c2843cc09
    resource: repo://internal/control/doc.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-ce0ad93f35811477bbfac2eb
    resource: repo://internal/control/types.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Control plane API

The control plane is **HTTP/JSON over a Unix domain socket** (`admin.sock`), not a TCP service. There is no network auth because there is no network: filesystem ownership plus peer credentials are the auth model. The CLI is its primary client; the Web UI talks to the daemon through the same controller surface indirectly via `admin.Service`.

## Socket lifecycle and security

- Path resolution: `--socket/-s` → `server.admin_socket` → `$XDG_RUNTIME_DIR/outpost/admin.sock` (fallback `os.TempDir()/outpost-<uid>/admin.sock`).
- On start the server creates the parent directory `0700`, verifies its ownership/permissions, refuses to unlink regular files or symlinks at the socket path, probes an existing socket with a 200 ms dial (refusing to clobber a live daemon; stale sockets are removed), binds, and `chmod`s the socket `0600`.
- Accepted connections are wrapped with `SO_PEERCRED` peer-UID verification.
- JSON POST bodies are capped at **64 KiB** (`413` beyond). Errors are `{"error":"…"}`. List endpoints normalize `null` to `[]`.
- Client timeouts: 10 s unary, 60 s for lifecycle actions; audit streaming is untimed with a 4 MiB line buffer.

Treat socket access as root-equivalent operator access: anyone who can write to `admin.sock` can reload config, restart upstreams, decide approvals, and reset sessions.

## Routes

| Route | Returns / accepts |
|---|---|
| `GET /v1/status` | `DaemonStatus {version, pid, uptime_sec, listen_addr, socket_path, upstreams[]}` |
| `GET /v1/upstreams` | `[]UpstreamStatus {name, transport, state, pid, tool_count, restart_count, last_error, last_healthy_at}` |
| `POST /v1/upstreams/{name}/{action}` | `action ∈ start\|stop\|restart` → `{status:"ok", upstream, action}`; `400` on invalid action or failure |
| `POST /v1/reload` | `{status:"reloaded"}`; HTTP 500 on error (prior config keeps running) |
| `GET /v1/audit/tail?lines=<n>&follow=<bool>` | `application/x-ndjson` stream of audit events; defaults `lines=20`, `follow=false`; 400 on invalid params |
| `GET /v1/tofu` | `[]TOFUPin {upstream, tool, status, canonical_hash, pending_hash, tier, exfil_sink, lying_hint, quarantine_reason, first_seen, updated_at, compiler_reasons, declared_read_only, declared_destructive}`; sets `X-Outpost-TOFU-Tampered: true\|false` |
| `POST /v1/tofu/{action}` | `action ∈ approve\|revoke\|reset` with JSON `{tool, upstream}`; `tool` required for approve/revoke, empty body allowed on reset → `{status:"ok", action}`; `400` on invalid action or failure |
| `GET /v1/tools` | Compiled tool manifests (`[]compiler.ToolManifest`) |
| `GET /v1/approvals` | `[]PendingApprovalView {id, trace_id, client_id, session_id, upstream, tool, redacted_args, tier, reason, requires_otp, created_at, expires_at}` |
| `POST /v1/approvals/{id}/decide` | JSON `{approve, otp?, reason?}` → `{status:"decided", id, approve}`; `400` on rejection/failure |
| `GET /v1/sessions` | `[]SessionView {session_key, client_id, session_id, risk_score, state, untrusted_input_ingested, max_sensitivity_read, post_untrusted_sink_calls, last_activity}` |
| `POST /v1/sessions/{id}/reset` | `{status:"reset", session_id}`; 400 blank id, 404 unknown, 503 unavailable |

## Live-vs-offline CLI behavior

Most `outpost` subcommands are **live-first**: they query the daemon over the socket and report real state. `tofu ls|trust|quarantine|reset` additionally falls back to opening the on-disk `tofu.json` store directly when no daemon is reachable — handy for inspecting pins while the gateway is down, with the caveat that offline edits apply to the file, not to a running daemon's in-memory view. Pure-config operations (clients, policies, secrets, upstream definitions) always edit `outpost.yaml`/the vault and then reload a reachable daemon.

See [CLI reference](cli.md) for the command surface and [Operations and reloads](../guides/operations-and-reloads.md) for reload semantics.
