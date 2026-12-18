// Package supervisor manages the runtime lifecycle, health state machine,
// crash recovery, and idle reaping of configured upstream MCP servers.
//
// # Architecture role
//
// [Supervisor] owns all [transport.UpstreamTransport] instances across the
// proxy:
//   - `internal/daemon`: constructs one [Supervisor] via [New] with a
//     [transport.TransportFactory] and [secrets.Vault], starts `eager`
//     upstreams at boot via [Supervisor.StartEager], delegates control-plane
//     upstream commands (`start`, `stop`, `restart`, `Status`, `Upstreams`) to
//     [Supervisor], and calls [Supervisor.Reload] on `SIGHUP` or
//     `POST /v1/reload` and [Supervisor.StopAll] on graceful shutdown.
//   - `internal/multiplexer`: acquires active transports via
//     [Supervisor.GetTransport], enumerates configured upstreams via
//     [Supervisor.UpstreamNames], updates discovered tool counts via
//     [Supervisor.SetToolCount], and broadcasts gateway-level notifications via
//     [Supervisor.BroadcastNotification].
//   - `internal/secrets` & `internal/config`: resolves `secret://` references
//     in `UpstreamConfig.Env` and `UpstreamConfig.Headers` via
//     [secrets.Vault.ResolveMap] before calling [transport.TransportFactory],
//     keeping decrypted credentials out of static config.
//   - `internal/control`: [Supervisor.Snapshot] builds sorted
//     [control.UpstreamStatus] views using [core.UpstreamState].
//
// # Lifecycle, crash recovery, and idle reaping
//
// Each configured upstream transitions through [core.StateStopped],
// [core.StateConnecting], [core.StateHealthy], [core.StateDegraded], and
// [core.StateFailed]:
//   - `eager` upstreams start during [Supervisor.StartEager]; `on_demand` (or
//     empty-mode) upstreams auto-start on first [Supervisor.GetTransport].
//     Callers arriving while any upstream (including `eager`) is in
//     [core.StateConnecting] coalesce onto the in-flight launch.
//   - A background ticker (`15s`) atomically reaps `on_demand` upstreams whose
//     `Lifecycle.IdleTimeout` has elapsed since last use.
//   - Unexpected transport exits (`Done()`) trigger exponential backoff retries
//     (`500ms * 2^(attempt-1)`, capped at `10s`) while counting failures in a
//     sliding `Lifecycle.RestartWindow` (default `1m`). Reaching
//     `Lifecycle.MaxRestarts` (default `5`) trips the circuit breaker into
//     [core.StateFailed] until an operator runs `outpost upstream start` or
//     `restart`.
//
// # Concurrency and contributor notes
//
// [Supervisor] is nil-safe on exported methods and protects its upstream map,
// vault pointer, and per-upstream state with an internal `sync.RWMutex`,
// coalescing concurrent cold-start callers via per-upstream launch channels and
// running transport `Start`, `Close`, and `Send` calls outside the lock.
package supervisor
