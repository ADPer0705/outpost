---
type: component
title: Supervisor
description: How Outpost starts, monitors, restarts, reloads, and reaps upstream MCP servers, including the state machine, backoff formula, circuit breaker threshold, and idle reaping semantics.
tags: [supervisor, lifecycle, restart, circuit-breaker, backoff, idle, reload]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-6d7eb46c866109ce48bdd816
    resource: repo://internal/supervisor/supervisor_test.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Supervisor

The supervisor owns one `managedUpstream` per configured upstream ([`supervisor.go#L23-L40`](../../internal/supervisor/supervisor.go#L23-L40)). It decides when a child process or HTTP client is started, coordinates concurrent cold-start callers via `startingCh`, detects stdio crashes, applies restart policy, stops idle on-demand upstreams, and diffs launch specs during live configuration reloads.

## State machine

```go
const (
    StateStopped    UpstreamState = "STOPPED"
    StateConnecting UpstreamState = "CONNECTING"
    StateHealthy    UpstreamState = "HEALTHY"
    StateDegraded   UpstreamState = "DEGRADED"
    StateFailed     UpstreamState = "FAILED"
)
```

```
                 StartUpstream / GetTransport(on_demand)
   STOPPED ─────────────────────────────────────────────► CONNECTING
      ▲                                                      │  launch ok
      │ StopUpstream / Reload (digest changed)               ▼
      │                                                   HEALTHY
      │                                                      │  process exits
      │                                                      ▼
      │                                                  DEGRADED ──backoff──► CONNECTING
      │                                                      │
      │                        failures >= max_restarts      │
      │                                                      ▼
      └──────────────────────────────────────────────────  FAILED
                        StopUpstream / manual start clears history
```

| State | Meaning |
| --- | --- |
| `STOPPED` | no transport; startable |
| `CONNECTING` | `launch` in progress (`startingCh` open) |
| `HEALTHY` | transport started and assigned |
| `DEGRADED` | crashed, waiting to retry |
| `FAILED` | circuit breaker tripped or startup failed |

`HEALTHY` means "the child process started" (or, for HTTP, "the client was constructed"). It does **not** mean the upstream answers MCP requests.

## Structure

Each `managedUpstream` holds `name`, `cfg`, `state`, `transport`, `cancel`, `launchCancel`, `startingCh`, `launchErr`, `launchDigest`, `intentional`, `toolCount`, `restartCount`, `failureTimes`, `lastError`, `lastHealthyAt`, and `lastUsedAt`, all guarded by the supervisor's single `sync.RWMutex` ([`supervisor.go#L23-L56`](../../internal/supervisor/supervisor.go#L23-L56)). [`New`](../../internal/supervisor/supervisor.go#L66-L88) creates every entry in `STOPPED`, starts the 15-second idle reaper (`reapIdleLoop`), and creates a root context cancelled by `StopAll`.

## Startup

### Eager versus on-demand

[`StartEager`](../../internal/supervisor/supervisor.go#L94-L111) starts only upstreams whose `lifecycle.mode` is `"eager"`, ignoring startup errors (recording `StateFailed` and `LastError` per upstream). Everything else (`"on_demand"`, empty, or unknown) starts on first transport request via `GetTransport`.

### StartUpstream & Launch

[`StartUpstream`](../../internal/supervisor/supervisor.go#L121-L195) and [`launch`](../../internal/supervisor/supervisor.go#L197-L270):
1. Unknown name → `unknown upstream %q`.
2. Already `HEALTHY` → no-op success.
3. Already `CONNECTING` (`startingCh != nil`) → waits on `<-waitCh` (respecting `parentCtx` and `s.ctx`), then returns `u.launchErr` if launch failed.
4. If `FAILED`, clears `failureTimes` (manual start resets the circuit breaker).
5. Sets `CONNECTING`, allocates `startingCh` and `launchCancel`, clears `lastError`, sets `intentional=false`, resolves `Env` and `Headers` via `vault.ResolveMap`, computes `launchDigest` via `hashLaunchSpec`, builds the transport via `factory`, and calls `tr.Start(launchCtx)`.
6. On success, stores `transport`, marks `HEALTHY`, sets `lastHealthyAt`/`lastUsedAt`, closes `startingCh`, and spawns `watchExit(name, tr)`. Failure during `launch` transitions directly to `FAILED` with no backoff retry.

## Crash handling

[`watchExit`](../../internal/supervisor/supervisor.go#L287-L394) blocks on `tr.Done()` and then:
1. Verifies the upstream still exists, still owns this transport, and was not intentionally stopped (`intentional == false`).
2. Defaults `max_restarts` to `5` when `<= 0` and `restart_window` to `1m` when unparseable or `<= 0`.
3. Prunes failure timestamps older than `restart_window` and appends `now`.
4. Records `lastError`, clears the transport, and cancels its context.
5. If `len(failureTimes) >= maxRestarts`, transitions to `FAILED` with `"circuit breaker tripped (<n> failures in <window>): <last error>"`.
6. Otherwise transitions to `DEGRADED`, increments `restartCount`, sleeps for exponential backoff `500ms * 2^(attempt-1)` capped at `10s`, and retries `launch` if still `DEGRADED` and not `intentional`.

## Stopping, restarting & idle reaping

- [`StopUpstream`](../../internal/supervisor/supervisor.go#L396-L434) marks `intentional = true`, cancels active/launch contexts, transitions to `STOPPED`, resets `toolCount` to `0`, and closes the transport.
- [`RestartUpstream`](../../internal/supervisor/supervisor.go#L436-L455) runs `StopUpstream`, increments `restartCount`, clears `failureTimes`, and calls `StartUpstream` (exposed as `outpost upstream restart <name>`).
- [`reapIdleOnce`](../../internal/supervisor/supervisor.go#L765-L800) runs every 15 seconds and stops `HEALTHY` `""` / `"on_demand"` upstreams whose `lastUsedAt` exceeds positive `idle_timeout` (`lastUsedAt` is refreshed by `GetTransport`).

## Serving transports & status snapshots

[`GetTransport`](../../internal/supervisor/supervisor.go#L628-L676) returns `HEALTHY` transports immediately (updating `lastUsedAt`), fails fast for `FAILED` upstreams with an `outpost upstream restart` hint, auto-starts `""`/`"on_demand"` modes, and returns `unavailable (state=<state>)` for non-healthy `eager` states. [`Snapshot`](../../internal/supervisor/supervisor.go#L678-L719) returns sorted `[]control.UpstreamStatus`.

## Reload semantics

[`Reload(cfg, vault)`](../../internal/supervisor/supervisor.go#L483-L591) replaces the vault pointer, closes and deletes removed upstreams, inserts new upstreams as `STOPPED` (starting them asynchronously if `mode == "eager"`), and compares `hashLaunchSpec(uCfg, resolvedEnv, resolvedHeaders)` against `existing.launchDigest`. Any active upstream whose launch spec or resolved secrets changed (or failed resolution) is stopped cleanly so the new spec takes effect on next launch (and restarted asynchronously if `mode == "eager"`), while unchanged running upstreams remain undisturbed.

## See also

- [Transport](transport.md) — `Start`, `Done`, and `Close` semantics.
- [Runtime model](../architecture/runtime-model.md) — goroutines and locking.
- [Troubleshooting](../guides/troubleshooting.md) — `FAILED` and `DEGRADED` diagnosis.
