---
type: architecture
title: Architecture overview
description: How Outpost is assembled from a single Go binary into ingress, multiplexer, supervisor, interceptor, vault, audit and control-plane packages, and which boundaries the code actually enforces.
tags: [architecture, packages, layering, daemon, mcp-proxy]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-26b8d16bf1495252d8124854
    resource: repo://internal/core/doc.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-d188bfa473f4942a6435c205
    resource: repo://internal/transport/factory.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Architecture overview

Outpost is one Go binary (`outpost`) that runs as a long-lived daemon. It accepts MCP
JSON-RPC over HTTP, translates each request into a call against one configured upstream
MCP server, applies an authorization rule before the call leaves the process, and records
the outcome to an audit log.

It is a *tool* proxy. The gateway advertises exactly one MCP capability, `tools`
([`multiplexer.go`](../../internal/multiplexer/multiplexer.go) `handleInitialize`), and
dispatches exactly four methods. Everything else — prompts, resources, sampling,
completions, OAuth, prompt-injection scanning, capability pinning — is absent from this
tree. `README.md` documents a larger design that was removed; treat the source as the only
authority.

## Scope of this implementation

| Capability | State in this tree |
| --- | --- |
| MCP ingress over stateless HTTP POST | implemented |
| MCP ingress over stdio | not implemented |
| Gateways `tools/list` and `tools/call` | implemented |
| Namespacing as `upstream__tool` | implemented, separator hardcoded |
| Per-client policy profiles | implemented |
| Bubblewrap sandbox for stdio upstreams | implemented, opt-in per upstream |
| AES-256-GCM secret vault with `secret://` refs | implemented |
| JSONL audit trail + OTLP trace export | implemented |
| Unix-socket control plane | implemented |
| Prompts, resources, completions | not implemented |
| OAuth / dynamic client registration | not implemented |
| Prompt-injection or content inspection | not implemented |
| Metrics endpoint, `/events` SSE bus | not implemented |
| Capability baselines / quarantine | not implemented |

## Process topology

```
                        TCP 127.0.0.1:8080
   MCP client ────────────────► ┌──────────────────────────────────────────┐
   (Bearer token)               │ cmd/outpost → internal/cli → daemon.Run  │
                                │                                          │
                                │  internal/ingress   POST /mcp            │
                                │        │                                 │
                                │        ▼                                 │
                                │  internal/multiplexer                    │
                                │   initialize · ping · tools/list · call  │
                                │        │              ▲                  │
                                │        │ RunRequest   │ RunResponse      │
                                │        ▼              │                  │
                                │  internal/interceptor (policy pipeline)  │
                                │        │                                 │
                                │        ▼                                 │
                                │  internal/supervisor  (one per upstream) │
                                │        │                                 │
                                │        ▼                                 │
                                │  internal/transport  stdio | http        │
                                └────────┬───────────────────┬─────────────┘
                                         │                   │
                                   bwrap child          remote MCP
                                   (stdio MCP)          (Streamable HTTP)

   side channels: internal/audit (JSONL + OTLP), internal/secrets (vault),
                  internal/control (unix socket /v1/*)
```

## Package map

| Package | Responsibility | Key types | Internal imports |
| --- | --- | --- | --- |
| `internal/core` | Dependency-free domain vocabulary shared by every layer. | `JSONRPCMessage`, `JSONRPCError`, `CallContext`, `Decision`, `UpstreamState` | none |
| `internal/config` | YAML schema, load/save, path expansion, defaults. | `Config`, `UpstreamConfig`, `PolicyProfile` | none |
| `internal/secrets` | Encrypted secret store and `secret://` resolution. | `Vault` | none |
| `internal/version` | Build metadata injected by `-ldflags`. | `Version`, `Commit`, `String()` | none |
| `internal/transport` | Byte-level MCP framing over a child process or HTTP. | `UpstreamTransport`, `StdioTransport`, `StreamableHTTPTransport` | config |
| `internal/supervisor` | Upstream process lifecycle, restart policy, idle reaping. | `Supervisor`, `managedUpstream` | config, control, core, secrets, transport |
| `internal/interceptor` | Pre/post call policy pipeline. | `Interceptor`, `Pipeline`, `PolicyInterceptor` | config, core, control |
| `internal/multiplexer` | MCP gateway: method dispatch, namespacing, ID remapping, audit calls. | `Multiplexer`, `upstreamSession` | audit, core, interceptor, supervisor, transport |
| `internal/audit` | Asynchronous audit writer, ring buffer, subscriber fan-out, OTLP export. | `Event`, `Logger`, `otlpExporter` | none |
| `internal/ingress` | HTTP routes and bearer authentication. | `HTTPHandler` | core, interceptor, multiplexer |
| `internal/control` | Unix-socket HTTP API and its client. | `Controller`, `Server`, `Client`, `DaemonStatus` | audit, core |
| `internal/daemon` | Composition root: wires every subsystem and owns process lifetime. | `Daemon` | audit, config, control, ingress, interceptor, multiplexer, secrets, supervisor, transport |
| `internal/cli` | Cobra command tree and output formatting. | `Options` | config, control, daemon, interceptor, secrets, version |

Two rules are visible in the import graph and worth preserving:

- `core`, `config`, `secrets`, `version` and `audit` import nothing else from the module.
  `core/doc.go` states the intent: "Everything imports core, core imports nothing internal."
- Only `daemon` imports the full set. Nothing imports `daemon` except `cli` and
  `cmd/outpost`, so the composition root stays a leaf.

`internal/daemon` is therefore the only place where wiring decisions live. If you need to
know what Outpost runs, read `daemon.New`.

## Boot sequence

`daemon.New` performs all construction before any listener opens
([`daemon.go`](../../internal/daemon/daemon.go)):

1. `config.Load(configPath)` parses YAML into `*config.Config`.
2. `secrets.OpenVault` reads the hex master key and returns a `Vault`. It does not
   decrypt anything yet; each `ResolveMap` call reloads and decrypts the vault file.
3. `audit.NewLogger` opens the JSONL file in append mode, preloads the last 100 events
   into the ring, and starts the writer goroutine.
4. The control socket path falls back to `cfg.Server.AdminSocket` when the CLI passed
   an empty `--socket`.
5. A default `transport.TransportFactory` closure is installed unless one is injected.
   It closes over the daemon's config mutex so `Reload` can swap upstream definitions.
6. `supervisor.New` creates one `managedUpstream` per configured upstream, all in
   `STOPPED`, and starts the idle-reaper goroutine.
7. A pipeline containing only `PolicyInterceptor` is built. The pipeline is the
   extension seam for future interceptors.
8. `multiplexer.New` receives the supervisor, pipeline, config getter and audit logger.
9. `ingress.NewHTTPHandler` and `control.NewServer` are constructed; the control server
   binds nothing until `Run`.
10. The `http.Server` is created with a 10-second `ReadHeaderTimeout`.

`daemon.Run` then installs signal handling, starts the control socket, calls
`StartEager` for upstreams whose `lifecycle.mode` is `eager`, and blocks on the HTTP
listener. See [Runtime model](runtime-model.md) for shutdown ordering.

## Layering consequences

Because `multiplexer` depends on `supervisor`, `interceptor` and `audit`, it cannot be
unit-tested without fakes for all three. The test file constructs exactly that: a
`fakeMCPServer` implementing `transport.UpstreamTransport`, a real `Supervisor` over it,
and a real `Pipeline`
([`multiplexer_test.go`](../../internal/multiplexer/multiplexer_test.go)).

Because `ingress` depends on `multiplexer` but `multiplexer` never imports `ingress`,
the transport can be replaced (for example by an in-process stdio ingress) without
touching the protocol core. There is no such transport in this tree yet.

Because `control` depends only on `audit` and `core`, the daemon satisfies
`control.Controller` structurally. `control.Server` never imports `daemon`, so the
dependency points one way at the interface boundary.

## Extension seams

| Seam | Interface | Where to plug in |
| --- | --- | --- |
| New request/response policy | `interceptor.Interceptor` (`Name`, `OnRequest`, `OnResponse`) | append to `interceptor.NewPipeline` in `daemon.New` |
| New upstream transport kind | `transport.UpstreamTransport` (`Start`, `Send`, `Receive`, `Done`, `PID`, `Close`) | extend `transport.Build` switch |
| New control operation | `control.Controller` | add a `mux.HandleFunc` in `control.NewServer` |
| New CLI command | Cobra command constructor returning `*cobra.Command` | add to `root.AddCommand` in `cli.NewRootCmd` |

`Pipeline.RunResponse` iterates interceptors in reverse order, so a response passes
through the same stack as an onion. `Pipeline.RunRequest` stops at the first decision
whose action is neither empty nor `ALLOW`.

## Deliberate limitations to keep in mind

- The MCP protocol version is a constant (`2024-11-05`); Outpost does not negotiate.
- The namespace separator is a constant `__`; there is no configuration key for it,
  despite README examples.
- `tools/list` fans out to every configured upstream, including disabled-by-state ones,
  and silently drops upstreams that fail to answer within 30 seconds.
- Only `tools/call` is audited. `tools/list` updates tool counts but writes no audit
  event.
- The HTTP ingress has no `/metrics` and no `/events`; the only observability surfaces
  are the audit file, the OTLP exporter and the control socket.

## See also

- [Request lifecycle](request-lifecycle.md) — the same architecture seen as one request.
- [Runtime model](runtime-model.md) — goroutines, locks and shutdown.
- [Quickstart](../quickstart.md) — running the assembled system.
