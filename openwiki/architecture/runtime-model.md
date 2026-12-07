---
type: architecture
title: Runtime model, concurrency and shutdown
description: Goroutines, lock hierarchy, channel backpressure, child process groups (upstream stdio, egress proxy, ONNX detector), hot-reload semantics, and safe shutdown ordering in Outpost v2.1.0.
tags: [concurrency, goroutines, shutdown, signals, mutex, backpressure]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-d6955b245fb36c89fd7f42d2
    resource: repo://internal/detector/detector.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Runtime model, concurrency and shutdown

Outpost runs as one main daemon process (`outpost serve`) managing optional sandboxed child MCP servers, temporary netns egress proxies, an optional `outpost-detector` ONNX stdio worker, and per-call goroutines.

## Goroutine & subprocess inventory

| Runner | Started by | Lifetime | Purpose |
| --- | --- | --- | --- |
| main goroutine | `cmd/outpost` | process lifetime | waits on `SIGINT`/`SIGTERM` or HTTP error in [`Daemon.Run`](../../internal/daemon/daemon.go#L317-L401) |
| SIGHUP watcher | `Daemon.Run` | until cancel | invokes `Daemon.Reload` on `SIGHUP` |
| MCP HTTP server | `Daemon.Run` | until `Shutdown` | serves `POST /mcp`, `GET /mcp` (`405`), `GET /healthz` |
| Control HTTP server | `control.Server.Start` | until `Shutdown` | Unix socket `/v1/*` API (`0600`) |
| Idle reaper | `supervisor.New` | until `StopAll` cancels `s.ctx` | reaps idle `on_demand` upstreams every 15s |
| Exit watcher | `supervisor.launch` | per upstream launch | sliding-window backoff & circuit breaker |
| Stdio stdout/stderr/waiter | `StdioTransport.Start` | child lifetime | JSONL framing, 10-line stderr tail, process wait & sandbox hook cleanup |
| Egress proxy accept & tunnels | `sandbox.StartEgressProxy` | until `Close` / `hookCleanup` | netns Unix socket HTTP/CONNECT allowlist proxy |
| Sandbox loopback bridge | `sandbox.RunShim` (child) | child lifetime | in-sandbox `127.0.0.1` HTTP_PROXY -> UDS bridge |
| Session read loop | `Multiplexer.acquireSession` | transport lifetime | routes responses by ID, invalidates on `list_changed`, spawns server-RPC deny handler |
| Audit writer loop | `audit.NewSignedLogger` | until `Close` | Ed25519 hash-chain signing, JSONL write, OTLP dispatch, ring/subscriber fan-out |
| OTLP sender | `otlpExporter.export` | per exported event | best-effort HTTP POST capped at 8 concurrent callers |

[`StreamableHTTPTransport`](../../internal/transport/http.go#L41-L67) starts no background goroutine; `Receive()` is populated synchronously inside `Send`, and `Done()` is closed only by [`Close`](../../internal/transport/http.go#L393-L409).

## Signal handling and hot reload

`Daemon.Run` cancels on `SIGINT`/`SIGTERM` and reloads on `SIGHUP` via [`Daemon.Reload`](../../internal/daemon/daemon.go#L601-L650), which reloads YAML, reopens the AES-256-GCM vault, rebuilds the DLP Vault Aho-Corasick matcher, swaps `hitl.Gate` and `broker.Manager` vault references, invalidates `discovery.Guard` manifest caches (`InvalidateAll`), swaps `d.cfg` under `d.mu.Lock()`, calls [`Supervisor.Reload`](../../internal/supervisor/supervisor.go#L387-L429), and records an admin audit event.

| Config Area | Takes effect on `SIGHUP`? | Requires Restart |
| --- | --- | --- |
| `auth.clients`, `policies`, `server.allowed_*`, `dlp`, `taint`, `rate_limit`, `hitl.timeout` | yes | no |
| Vault secrets (DLP + HITL + OAuth broker) | yes | upstream restart for stdio `env` |
| Added/removed upstreams | yes | no |
| Running upstream `command`/`args`/`env`/`sandbox` | stored | yes (`outpost upstream restart`) |
| `server.listen`, `observability.audit_log`, `security.tofu`, `security.detector` | ignored | full daemon restart |

## Lock domains & child-process safety

| Owner | Mutex / Sync | Protects |
| --- | --- | --- |
| `Daemon` | `mu sync.RWMutex` | hot-reloaded `*config.Config` |
| `Supervisor` | `mu sync.RWMutex` | `upstreams` state/config map |
| `Multiplexer` | `sessionsMu`, `syncMu` | `sessions` map, lazy single-flight tool discovery |
| `upstreamSession` | `pendingMu`, `initMu`, `nextID` | `pending[id]` map, one-time initialize |
| `detector.Service` | `ioMu`, `mu` (`Setpgid: true`) | stdio frame serialization (`ioMu`) separate from worker state (`mu`) |
| `audit.Logger` | `sendMu`, `mu`, `closeOnce` | prevents send-on-closed-channel during shutdown; protects ring & subs |
| `taint.Store`, `session.Manager`, `ratelimit.Limiter`, `tofu.Store`, `hitl.Gate`, `broker.Manager` | per-store `sync.Mutex` / `RWMutex` | per-session maps, bounded histories, TOFU disk writes, pending approvals |

Key concurrency invariants:

- **No deadlock on hung ONNX sidecars:** [`detector.Service.roundTrip`](../../internal/detector/detector.go#L703-L796) serializes stdio I/O under `s.ioMu` without holding `s.mu` across blocking `stdin.Write` or `reader.Scan`. In-flight stdio IPC is bounded by `lifeCtx` and `workerCallTimeout` (`5s`, matching `workerProbeTimeout` for startup `probe`); if that timeout fires, `killProcessLocked()` sends `SIGKILL` to `-cmd.Process.Pid` (killing the whole process group) and closes `stdin` so stdout hits EOF immediately and `Healthy()`/`Close()` never block.
- **No lost or crossed upstream frames:** [`roundTrip`](../../internal/multiplexer/multiplexer.go#L794-L845) registers `pending[upID]` before calling `Send`; [`readLoop`](../../internal/multiplexer/multiplexer.go#L708-L779) rejects server-initiated requests on a separate path (`-32015`) and closes all pending response channels when the transport closes.
- **Bounded memory & backpressure:** `audit.Logger` drops events quietly when the 256-slot channel is full (`209-221`) and skips slow tail subscribers beyond 64 queued items (`253-273`); `taint.Store` & `session.Manager` evict sessions idle >30m; `ratelimit.Limiter` sweeps expired keys and evicts the oldest loop entry when map size reaches `8192`.

## Shutdown ordering

```mermaid
flowchart TD
  Sig["SIGINT / SIGTERM"] --> Cancel["1. cancelRun & stop SIGHUP watcher"]
  Cancel --> HTTP["2. mcpServer.Shutdown(5s)\nDrain HTTP & HITL waiters"]
  HTTP --> Sup["3. supervisor.StopAll()\nClose upstreams & egress proxies"]
  Sup --> Det["4. detectorSvc.Close()\nGraceful shutdown RPC / SIGKILL pgid"]
  Det --> Ctrl["5. ctrlServer.Shutdown(5s)\nUnlink admin.sock"]
  Ctrl --> Audit["6. auditLog.Close()\nsendMu lock -> drain signer & OTLP -> close file"]
```

```
SIGINT / SIGTERM
  │
  ├─ cancelRun() & <-sighupDone  (stop SIGHUP reload goroutine)
  ├─ d.mcpServer.Shutdown(5s)    (drain in-flight HTTP requests & HITL waiters)
  ├─ d.supervisor.StopAll()      (cancel upstream contexts + close transports/egress proxies)
  ├─ d.detectorSvc.Close()       (graceful "shutdown" RPC + SIGKILL worker process group fallback)
  ├─ d.ctrlServer.Shutdown(5s)   (close HTTP-over-Unix server + unlink admin.sock)
  └─ d.auditLog.Close()          (sendMu write lock -> close ch -> drain signer/file/OTLP/subs -> close file)
```

Because `mcpServer.Shutdown` drains HTTP handlers *before* `auditLog.Close()`, and `Logger.Record`/`Close` synchronize on `sendMu` + `closeOnce` ([`audit.go`](../../internal/audit/audit.go#L209-L299)), concurrent tool completions during shutdown cannot trigger a send-on-closed-channel panic ([`daemon.go`](../../internal/daemon/daemon.go#L352-L363)).

## See also

- [Upstream supervisor](../components/supervisor.md) — restart backoff & circuit breaker.
- [Audit and telemetry](../components/audit-and-telemetry.md) — hash-chain signing & OTLP export.
- [HITL approvals and TOTP](../components/hitl-approvals.md) — blocking yield/resume lifecycle.
