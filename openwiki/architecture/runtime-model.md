---
type: architecture
title: Runtime model, concurrency and shutdown
description: The goroutines, mutexes, channels and drop policies that keep Outpost running, plus the exact signal handling and shutdown ordering, including known races.
tags: [concurrency, goroutines, shutdown, signals, mutex, backpressure]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Runtime model, concurrency and shutdown

Outpost is a single process with a small, fixed set of long-lived goroutines and one
short-lived goroutine per in-flight upstream request. There is no worker pool, no queue
between ingress and upstreams, and no request-level admission control.

## Goroutine inventory

| Goroutine | Started by | Lifetime | Purpose |
| --- | --- | --- | --- |
| main | `cmd/outpost` | process | blocks in `Daemon.Run` select |
| SIGHUP watcher | `Daemon.Run` | until context cancel | reload config on each `SIGHUP` |
| HTTP listener | `Daemon.Run` | until shutdown | `ListenAndServe` |
| control listener | `control.Server.Start` | until shutdown | unix-socket HTTP |
| idle reaper | `supervisor.New` | until `StopAll` cancels `s.ctx` | stop idle on-demand upstreams every 15 s |
| exit watcher | `supervisor.launch` | until transport `Done()` closes | restart policy |
| transport stdout reader | `StdioTransport.Start` | until child stdout closes | line framing into `recvCh` |
| transport stderr reader | `StdioTransport.Start` | until child stderr closes | keep last 10 lines |
| process waiter | `StdioTransport.Start` | until child exits | deliver exit status on `doneCh` |
| session read loop | `Multiplexer.acquireSession` | until transport `Receive()` closes | demultiplex responses by ID |
| audit writer | `audit.NewLogger` | until `Close` | persist, export, fan out |
| OTLP sender | `otlpExporter.export` | per event | best-effort POST |
| `tools/list` fan-out | `handleToolsList` | per request | one per upstream |
| audit tail handler | `control.handleAuditTail` | per streaming client | NDJSON flush loop |

Note that `StreamableHTTPTransport` starts **no** goroutine: its `Receive()` channel is
filled synchronously by `Send`, so an HTTP upstream has no background liveness monitor.
Its `Done()` channel is never written and is closed only by `Close()`.

## Signal handling

`Daemon.Run` installs two handlers:

```go
ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
defer stop()

sighup := make(chan os.Signal, 1)
signal.Notify(sighup, syscall.SIGHUP)
defer signal.Stop(sighup)
```

`SIGINT` and `SIGTERM` cancel the root context. `SIGHUP` is handled in a dedicated
goroutine that calls `Daemon.Reload` and prints either

```
Reloaded configuration from <path>
```

to stdout, or

```
SIGHUP reload failed: <err>
```

to stderr. A failed reload leaves the previous configuration in place; the daemon keeps
serving.

Reload replaces `d.cfg` under the daemon write lock, reopens the vault, and hands both to
`Supervisor.Reload`. It does **not**:

- rebind the HTTP listener when `server.listen` changed;
- restart any running upstream, even if its command or args changed;
- re-register clients or re-read token hashes into memory (they are read per request, so
  new tokens do take effect);
- resize the audit logger.

## Lock domains

| Owner | Lock | Protects |
| --- | --- | --- |
| `Daemon` | `sync.RWMutex` | the current `*config.Config` pointer |
| `Supervisor` | `sync.RWMutex` | `upstreams` map, every `managedUpstream` field |
| `Multiplexer` | `sessionsMu` | `sessions` map keyed by transport |
| `upstreamSession` | `pendingMu` | `pending` map of upstream ID to response channel |
| `upstreamSession` | `initMu` | `initialized` flag and handshake serialization |
| `upstreamSession` | `atomic.Int64` | `nextID` |
| `audit.Logger` | `sync.RWMutex` | `ring`, `subs`, `closed` |
| `StdioTransport` | `writeMu` | serialized writes to child stdin |
| `StdioTransport` | `stderrMu` | last-10-lines buffer |

Lock-ordering rules the code follows:

- The daemon config lock is never held while acquiring a supervisor lock. `daemon.New`
  installs a factory closure that takes `d.mu.RLock()` only to read the upstream config,
  then releases before calling `transport.Build`.
- `Supervisor.GetTransport` releases `s.mu` before calling `StartUpstream`, which takes it
  again. It re-checks the state after the restart.
- The audit logger's lock is held while fanning out to subscribers, but the send to each
  subscriber is non-blocking, so a stalled client cannot hold it for long.
- `handleToolsCall` never holds a mutex while performing I/O.

One consequence of the supervisor design is that `watchExit` holds the write lock while it
mutates failure history, releases it before sleeping for backoff, then re-acquires for a
read check. During that sleep, a manual `StopUpstream` sets `intentional`, which the
post-sleep check observes; that is how manual stops win over pending restarts.

## Channel and buffer policy

| Channel | Capacity | Overflow behavior |
| --- | --- | --- |
| `audit.Logger.ch` | 256 | `Record` increments `dropped` and returns; the event is lost |
| audit ring | 100 events | oldest shifted out |
| audit subscriber | 64 | frame dropped for that subscriber only |
| OTLP semaphore | 8 concurrent | export skipped |
| stdio `recvCh` | 64 | the reader blocks; child stdout backpressure |
| HTTP `recvCh` | 64 | `Send` blocks while filling |
| `respCh` per request | 1 | one response, then discarded |
| supervisor `doneCh` | 1 | single exit status |

The audit path is therefore lossy by design. `Logger.DroppedCount()` exposes the counter
but nothing in the CLI or control API currently reads it. Audit completeness is
best-effort, not a guarantee.

## In-flight request handling

`roundTrip` registers a buffered channel in `pending[upID]` **before** `Send`, so a
response that arrives quickly cannot be lost. Three outcomes are possible:

1. Response received: the read loop deletes the entry and sends on the channel.
2. Context done or send error: `roundTrip` deletes its own entry and returns.
3. Transport closes: `readLoop` deletes every entry and **closes** each channel.

Case 3 is what prevents a hung client when a stdio child dies:
`roundTrip`'s receive reports `!ok` and returns
`upstream %q closed connection mid-request`.

`readLoop` ignores JSON-RPC notifications from upstreams entirely and ignores any response
whose `id` does not parse as an `int64`. String or null IDs from an upstream are dropped,
so a non-conforming upstream will appear to hang until the 45-second call timeout.

## Shutdown ordering

```
SIGINT/SIGTERM
   │
   ├─ root context cancelled
   ├─ print "\nShutting down Outpost..."
   ├─ supervisor.StopAll()
   │     ├─ s.cancel()  (cancels all child contexts)
   │     └─ StopUpstream for every name (intentional=true, Close transport)
   ├─ http.Server.Shutdown(5s)   ← stops accepting, waits for handlers
   ├─ audit.Logger.Close()       ← flush queue, close subscribers, close file
   └─ control.Server.Shutdown(5s) ← stop unix listener, remove socket file
```

Both `Shutdown` calls share one 5-second context created before the sequence, so the
second call gets whatever budget the first left. If HTTP shutdown consumes the full
budget, the control server is asked to shut down with an already-expired context and
returns immediately.

### Known shutdown race

`auditLog.Close()` runs **before** `mcpServer.Shutdown()` finishes draining in-flight
handlers. `Close` closes `l.ch`. `Logger.Record` performs a non-blocking send:

```go
select {
case l.ch <- ev:
default:
    l.dropped.Add(1)
}
```

A send on a closed channel panics even inside `select`. A `tools/call` that finishes
between the audit close and the completion of HTTP shutdown can therefore panic the
process. In practice the supervisor stops upstreams first, so most calls fail fast and
return before the close, but the window is real. If you are hardening the daemon, move
`auditLog.Close()` after `mcpServer.Shutdown` returns.

## Reload versus restart matrix

| Change | Reload effect | Needs restart |
| --- | --- | --- |
| `auth.clients` | effective immediately (read per request) | no |
| `policies` | effective immediately (read per call) | no |
| vault contents / master key | effective on next `ResolveMap` | no |
| `upstreams.<name>.lifecycle` | effective for future starts | no |
| `upstreams.<name>.command`/`args`/`env` | stored, not applied | yes, or `outpost upstream restart NAME` |
| add/remove upstreams | map updated; removed ones stopped | no |
| `server.listen` | ignored | yes |
| `observability.audit_log` | ignored | yes |

`Supervisor.Reload` stops and deletes upstreams that disappeared from config, updates the
`cfg` field of surviving upstreams, and inserts new entries in `STOPPED`. It does not
touch live transports, so a surviving upstream keeps running with its old command line
while reporting the new config in status output.

## See also

- [Supervisor](../components/supervisor.md) — restart and circuit-breaker logic.
- [Audit and telemetry](../components/audit-and-telemetry.md) — queue and ring details.
- [Control plane](../components/control-plane.md) — the streaming tail handler.
