---
type: component
title: Upstream supervisor
description: How Outpost starts, monitors, restarts and reaps upstream MCP servers, including the state machine, backoff formula, circuit breaker threshold and idle reaping semantics.
tags: [supervisor, lifecycle, restart, circuit-breaker, backoff, idle]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-6d7eb46c866109ce48bdd816
    resource: repo://internal/supervisor/supervisor_test.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Upstream supervisor

The supervisor owns one `managedUpstream` per configured upstream. It decides when a child
process or HTTP client is started, detects stdio crashes, applies restart policy, and stops
idle on-demand upstreams. It is the only component that calls `transport.Build`.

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
      │ StopUpstream                                         ▼
      │                                                   HEALTHY
      │                                                      │  process exits
      │                                                      ▼
      │                                                  DEGRADED ──backoff──► CONNECTING
      │                                                      │
      │                        failures ≥ max_restarts       │
      │                                                      ▼
      └──────────────────────────────────────────────────  FAILED
                        StopUpstream / manual start clears history
```

| State | Meaning |
| --- | --- |
| `STOPPED` | no transport; startable |
| `CONNECTING` | `launch` in progress |
| `HEALTHY` | transport started and assigned |
| `DEGRADED` | crashed, waiting to retry |
| `FAILED` | circuit breaker tripped or startup failed |

`HEALTHY` means "the child process started" (or, for HTTP, "the client was constructed"). It
does **not** mean the upstream answers MCP requests. An upstream that exits immediately after
starting will be `HEALTHY` for a few milliseconds; one that starts and then hangs stays
`HEALTHY` until a call times out.

## Structure

```go
type managedUpstream struct {
    name          string
    cfg           config.UpstreamConfig
    state         core.UpstreamState
    transport     transport.UpstreamTransport
    cancel        context.CancelFunc
    intentional   bool
    toolCount     int
    restartCount  int
    failureTimes  []time.Time
    lastError     string
    lastHealthyAt *time.Time
    lastUsedAt    time.Time
}
```

All fields are guarded by the supervisor's single `sync.RWMutex`. `Supervisor.New` creates
every entry in `STOPPED` and starts the idle reaper. It also creates a background root
context that is cancelled by `StopAll`.

## Startup

### Eager versus on-demand

`StartEager` starts only upstreams whose `lifecycle.mode` is exactly `"eager"`, and ignores
start errors:

```go
for _, name := range eager {
    _ = s.StartUpstream(ctx, name)
}
```

Everything else (`"on_demand"`, empty, or an unknown value) starts on first use.
`GetTransport` treats both `""` and `"on_demand"` as auto-startable, so a typo such as
`"ondemand"` still behaves as on-demand but is never eager.

### StartUpstream

1. Unknown name → `unknown upstream "<name>"`.
2. Already `HEALTHY` or `CONNECTING` → no-op success.
3. If `FAILED`, clear `failureTimes` (a manual start resets the breaker).
4. Set `CONNECTING`, clear `lastError`, set `intentional=false`.
5. `launch`.

The `parentCtx` argument is accepted but not used: `launch` derives its child context from
the supervisor's root context. Cancelling the caller does not cancel the start.

### launch

```go
resolvedEnv, _    := s.vault.ResolveMap(uCfg.Env)
resolvedHeaders,_ := s.vault.ResolveMap(uCfg.Headers)
tr, err := s.factory(name, resolvedEnv, resolvedHeaders)
ctx, cancel := context.WithCancel(s.ctx)
tr.Start(ctx)
```

Failure at any step sets `FAILED` with the error text and returns it. A nil factory produces
`no transport factory configured`. A nil vault is only safe when both `env` and `headers` are
empty, because `ResolveMap` short-circuits on an empty map before dereferencing the vault.

On success the transport is stored, the state becomes `HEALTHY`, `lastHealthyAt` and
`lastUsedAt` are set to now, and `watchExit` starts for that specific transport value.

Secrets are resolved on **every** launch. Changing a secret and restarting the upstream picks
up the new value without restarting the daemon.

## Crash handling

`watchExit` blocks on `tr.Done()` and then:

1. Verifies the upstream still exists, still owns this transport, and was not intentionally
   stopped. Otherwise it returns silently.
2. Defaults `max_restarts` to 5 when zero or negative.
3. Defaults `restart_window` to 1 minute when unparseable or non-positive.
4. Prunes failure timestamps older than the window, appends now.
5. Records `lastError`, clears the transport and cancels its context.
6. If `len(failureTimes) >= maxRestarts`, transitions to `FAILED` with

   ```
   circuit breaker tripped (<n> failures in <window>): <last error>
   ```

7. Otherwise transitions to `DEGRADED`, increments `restartCount`, computes backoff and
   retries.

### Backoff formula

```go
attempt := len(u.failureTimes)
backoff := time.Duration(500*(1<<(attempt-1))) * time.Millisecond
if backoff > 10*time.Second { backoff = 10 * time.Second }
```

| Consecutive failure | Backoff |
| --- | --- |
| 1 | 500 ms |
| 2 | 1 s |
| 3 | 2 s |
| 4 | 4 s |
| 5 | 8 s |
| 6+ | 10 s |

Because `attempt` comes from the **pruned** failure list, a stable process that crashes once
an hour always retries after 500 ms: old failures fall out of the window before the count is
computed.

### Threshold semantics

`max_restarts` is a failure threshold, not a retry budget. With `max_restarts: 2`, the second
failure inside the window trips the breaker; there is exactly one automatic retry. With
`max_restarts: 1`, the first crash is terminal.

A failure that happens during `launch` (as opposed to after a successful start) goes straight
to `FAILED` with no backoff and no retry, because there is no exit watcher yet.

## Stopping

`StopUpstream`:

1. Sets `intentional = true` so the pending exit watcher does not restart.
2. Captures and clears `cancel` and `transport`.
3. Sets `STOPPED` and resets `toolCount` to 0.
4. Cancels the child context and calls `transport.Close()`.

`Close` errors are returned to the caller. For stdio this is the result of
`cmd.Process.Kill()`; killing a process that already exited can return
`os: process already finished`, which would surface as a stop failure.

`StopAll` cancels the root context, then stops every upstream. After this, the supervisor is
terminal: a later on-demand start derives from the cancelled root context, so the transport
`Start` usually fails immediately.

## Restart

`RestartUpstream` = `StopUpstream`, then increment `restartCount`, clear `failureTimes`, then
`StartUpstream`. It is the documented remedy for a `FAILED` upstream and is exposed as
`outpost upstream restart NAME`.

## Idle reaping

`reapIdleLoop` ticks every 15 seconds and calls `reapIdleOnce`, which stops an upstream only
when **all** of these hold:

- state is `HEALTHY` and a transport exists;
- `lifecycle.mode` is `""` or `"on_demand"`;
- `lifecycle.idle_timeout` parses as a positive duration;
- `lastUsedAt` is non-zero and `now - lastUsedAt >= idle_timeout`.

`lastUsedAt` is refreshed in `GetTransport` on every successful `HEALTHY` lookup, which means
both `tools/list` and `tools/call` count as activity. A `tools/list` fan-out therefore keeps
every healthy upstream alive.

The reaper runs on a 15-second ticker, so the effective timeout granularity is 15 seconds:
`idle_timeout: 10s` may take up to 25 seconds to act.

## Serving transports

`GetTransport` is the hot path:

```go
if state == HEALTHY && transport != nil {
    lastUsedAt = now
    return transport
}
if state == FAILED {
    return error: upstream "<n>" is in FAILED state (run `outpost upstream restart <n>`)
}
if mode == "" || mode == "on_demand" {
    StartUpstream(ctx, name)
    return transport if present
}
return error: upstream "<n>" unavailable (state=<state>)
```

Notable behaviors:

- A `DEGRADED` upstream is not waited for. During the backoff sleep, calls fail immediately
  with `unavailable (state=DEGRADED)` rather than queueing.
- An eager upstream that was stopped manually will not auto-start; calls return
  `unavailable (state=STOPPED)` until you start it.
- Concurrent calls for the same stopped upstream can both observe `STOPPED` and both call
  `StartUpstream`. The second call sees `CONNECTING` and returns nil, and both then read the
  transport under a read lock. The first caller may still observe a nil transport if the
  launch has not completed, producing a spurious `unavailable` error.

## Status snapshots

`Snapshot` returns `[]control.UpstreamStatus` sorted by name:

| Field | Source |
| --- | --- |
| `name` | map key |
| `transport` | configured transport string, not the live type |
| `state` | current state |
| `pid` | `transport.PID()`, 0 for HTTP |
| `tool_count` | last `tools/list` count |
| `restart_count` | automatic retries plus manual restarts |
| `last_error` | last failure text |
| `last_healthy_at` | last successful launch |

`Snapshot` uses the read lock, so a long `launch` (bounded by transport start) blocks status
queries only briefly.

## Reload semantics

`Reload(cfg, vault)`:

- replaces the vault pointer;
- for upstreams missing from the new config: mark intentional, cancel, close, delete;
- for existing names: replace `cfg` only;
- for new names: insert `STOPPED`.

It never restarts a running upstream, so a changed `command`, `args`, `env` or `sandbox`
block is not applied until a restart. It also leaves `failureTimes` untouched, so a reload
does not reset a tripped breaker.

Deleted upstreams disappear from `UpstreamNames`, so `tools/list` stops contacting them. Any
in-flight call that already obtained the transport can still complete.

## Tests

`internal/supervisor/supervisor_test.go` uses a `mockTransport` whose `crash` method sends on
`doneCh` and closes both channels. It asserts:

1. `GetTransport` auto-starts an `on_demand` upstream, and after a 50 ms idle timeout plus one
   `reapIdleOnce`, it returns to `STOPPED`.
2. With `max_restarts: 2` and a 1-minute window, two crashes separated by the 500 ms backoff
   transition the upstream to `FAILED`.

It does not test reload, restart, eager start or concurrent `GetTransport`.

## See also

- [Transport](transport.md) — what `Start`, `Done` and `Close` actually do.
- [Runtime model](../architecture/runtime-model.md) — goroutines and locking.
- [Troubleshooting](../guides/troubleshooting.md) — FAILED and DEGRADED diagnosis.
