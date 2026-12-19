---
type: architecture
title: Architecture overview
description: Outpost system map — ingress, multiplexer, security pipeline, supervisor and transports, and the data, control, and admin/UI planes.
tags: [architecture, overview, planes, pipeline]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-5d3e77d8390c61cdc64013d9
    resource: repo://internal/admin/service.go
  - id: openwiki-source-681b2e78a46858a949d2b5c2
    resource: repo://internal/config/doc.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-a0af64aa69977ee60e3a6979
    resource: repo://internal/daemon/doc.go
  - id: openwiki-source-2cd8b3df87cf1621c867d8d6
    resource: repo://internal/detector/doc.go
  - id: openwiki-source-5077c4f3702f08ce3e7ac36d
    resource: repo://internal/multiplexer/doc.go
  - id: openwiki-source-3e99867f39add63451b5c30c
    resource: repo://internal/secrets/doc.go
  - id: openwiki-source-f4584b15e803db7e19d9a7da
    resource: repo://internal/ui/server.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Architecture overview

Think of Outpost as three planes sharing one process:

1. **Data plane** — authenticated MCP traffic on `POST /mcp`. Agents talk here; upstreams are reached from here.
2. **Control plane** — the Unix-socket `/v1/*` API on `admin.sock`, used by the CLI against a running daemon.
3. **Admin/UI plane** — the loopback web UI (`/api/*` plus the embedded React SPA), sharing the same `admin.Service` operations as the CLI.

`internal/daemon` is the composition root: it loads config, enforces preflight, opens the vault, starts the detector, DLP, taint, session, HITL, broker, sandbox, multiplexer, ingress, control server, and (when configured) the UI server, then owns lifecycle and hot reload. `cmd/outpost` is only the process entrypoint; all behavior lives below it and is unit-testable without spawning processes.

## Data plane request path

```mermaid
flowchart TB
    Agent["MCP Agent"] -->|"POST /mcp (Bearer)"| Ingress["Ingress (internal/ingress)"]
    Ingress --> Mux["Multiplexer (internal/multiplexer)"]
    Mux --> Pipe["Onion Pipeline (forward / reverse)"]
    Mux --> Guard["Discovery Guard (sanitize, compile, TOFU)"]
    Mux --> HITL["HITL Gate (on SUSPEND)"]
    Mux --> Sup["Supervisor (internal/supervisor)"]
    Sup --> Tr["Transport (stdio bwrap / streamable_http)"]
    Tr --> Up["Upstream MCP Server"]
    Ingress -.-> Audit["Signed Audit Log (Ed25519)"]
    Pipe -.-> Audit
    HITL -.-> Audit
    Guard -.-> Audit
```

- **Ingress** (`internal/ingress`) hardens the edge: `Host`/`Origin` DNS-rebinding checks, bearer authentication, body-size limits, strict single-frame JSON-RPC, and session binding. See [HTTP API](../reference/http-api.md).
- **Multiplexer** (`internal/multiplexer`) answers `initialize`/`ping` itself, fans out `tools/list` across all configured upstreams in parallel, namespaces tools as `<upstream>__<tool>`, runs the security pipeline around every `tools/call`, yields to HITL on suspend, and rejects unsolicited upstream-initiated RPCs with `-32015`.
- **Supervisor** (`internal/supervisor`) owns upstream lifecycles: eager or on-demand start, idle reaping, crash backoff with a circuit breaker.
- **Transports** (`internal/transport`) implement `stdio` (Bubblewrap-sandboxed child processes) and `streamable_http` (SSRF-pinned dialer, TLS/mTLS, OAuth header injection).

## Planes and their trust boundaries

| Plane | Reachable by | Auth | Transport |
|---|---|---|---|
| Data (`POST /mcp`) | Configured MCP clients (agents) | Bearer token hashed with SHA-256, bound to a policy profile | TCP HTTP (loopback by default) |
| Control (`/v1/*`) | Local operator CLI | Unix socket filesystem permissions — anyone who can write to the socket is a full operator | `admin.sock` UDS |
| Admin/UI (`/api/*`) | Operator's browser on loopback | Single-use bootstrap token → HttpOnly session + CSRF header | Loopback TCP (`server.ui_listen`) |

That third row is the documented boundary: the control socket is intentionally operator-privileged, so its path permissions are part of your security posture. The UI exists to make the same operations (upstreams, clients, policies, secrets, approvals, TOFU, sessions, audit, doctor, model, config) browsable without making the daemon reachable from the network.

## Package layering

The layout is acyclic and layered so security primitives stay independently testable:

- **Leaf packages** (`core`, `config`, `secrets`, `version`) depend on no other internal packages.
- **Middle packages** (audit, compiler, detector, discovery, dlp, hitl, ingress, inspector, interceptor, ratelimit, sandbox, sanitizer, session, taint, tofu, transport, broker, preflight) depend downward only.
- **Composition** (`daemon`, `supervisor`, `multiplexer`, `control`, `admin`, `ui`, `cli`) wires the rest.

Every package ships a `doc.go` describing its role, invariants, and caveats — the [Package map](../reference/package-map.md) is the index into those.

## Runtime model notes

- The detector is an **in-process pure-Go Model2Vec engine** (`potion-base-8M`); there is no sidecar binary and the build is `CGO_ENABLED=0`.
- Listeners bind before eager upstreams start; `SIGINT`/`SIGTERM` drain and close, `SIGHUP` hot-reloads config/vault without dropping listeners.
- The embedded web UI is built by `npm --prefix web run build` into `web/dist` and served from the single binary (`make build` does both).

See [Request lifecycle](request-lifecycle.md) for the per-call flow and [Security model](../concepts/security-model.md) for the threat model.
