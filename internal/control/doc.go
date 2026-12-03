// Package control implements Outpost's local HTTP-over-Unix-domain-socket
// control plane ([Server], [Client], [Controller]) and the shared operational
// view, request, and response types exchanged across the daemon, CLI, and
// security subsystems.
//
// # Architecture role
//
// [Server] and [Client] bridge the running Outpost proxy daemon and the
// `outpost` CLI over a local Unix socket (`admin.sock`):
//   - `internal/daemon`: `Daemon` implements [Controller], constructs
//     [Server] via [NewServer] at startup, and shuts it down on `SIGINT`/
//     `SIGTERM` after stopping upstreams and closing `internal/audit.Logger`.
//     The socket path comes from `--socket`/`-s`, `server.admin_socket` in
//     `outpost.yaml`, or [config.DefaultSocketPath] (`$XDG_RUNTIME_DIR/outpost/admin.sock`
//     when `XDG_RUNTIME_DIR` is an absolute path, otherwise
//     `os.TempDir()/outpost-<uid>/admin.sock`).
//   - `internal/cli`: Operator subcommands create short-lived [Client]
//     instances via [NewClient] for `status`, `upstream ls/start/stop/restart`,
//     `reload`, `audit tail`, `tofu ls/trust/revoke/reset` (falling back to
//     offline `internal/tofu.Store` when the daemon is unreachable),
//     `approvals ls`, `approve`, `deny`, and `session ls/reset`.
//   - Cross-package shared types: `internal/supervisor` (`Supervisor.Snapshot`)
//     constructs [UpstreamStatus]; `internal/hitl` (`Gate.WaitApproval`,
//     `Gate.List`, desktop notifications) uses [PendingApprovalView]; and
//     `internal/interceptor` (`EvaluatePolicy`, `EvaluatePolicyWithTier`) plus
//     `internal/cli` (`outpost policy check`) use [PolicyCheckResponse]
//     (evaluated offline from config without a live control-plane route).
//
// # Control plane HTTP API
//
// [NewServer] registers 11 Go 1.22+ method-and-path routes on a private
// `*http.ServeMux`:
//   - `GET /v1/status` -> [DaemonStatus] (`Upstreams` normalized to `[]`)
//   - `GET /v1/upstreams` -> `[]UpstreamStatus`
//   - `POST /v1/upstreams/{name}/{action}` (`action`: `start`, `stop`, `restart`)
//     -> `{"status":"ok","upstream":...,"action":...}`
//   - `POST /v1/reload` -> `{"status":"reloaded"}` (HTTP 500 on error)
//   - `GET /v1/audit/tail?lines=<n>&follow=<true|1>` -> `application/x-ndjson`
//     stream of [audit.Event] records (defaults to `lines=20`, `follow=false`;
//     returns HTTP 400 if `lines` is negative or non-numeric)
//   - `GET /v1/tofu` -> `[]TOFUPin`
//   - `POST /v1/tofu/{action}` (`action`: `approve`, `revoke`, `reset`; JSON
//     [TOFUActionRequest]; empty body allowed on `reset`; `tool` required for
//     `approve`/`revoke`) -> `{"status":"ok","action":...}`
//   - `GET /v1/approvals` -> `[]PendingApprovalView`
//   - `POST /v1/approvals/{id}/decide` (JSON [ApprovalDecisionRequest])
//     -> `{"status":"decided","id":...,"approve":...}`
//   - `GET /v1/sessions` -> `[]SessionView`
//   - `POST /v1/sessions/{id}/reset` -> `{"status":"reset","session_id":...}`
//     (HTTP 404 when not found, HTTP 503 when session manager is unavailable)
//
// List endpoints normalize `nil` slices from [Controller] to empty JSON arrays
// (`[]`) rather than `null`. Error responses use `{"error":"<message>"}`.
//
// # Security model and socket lifecycle
//
// [Server.Start] ensures the parent directory exists with mode `0o700`, verifies
// via `validateSocketDir` that the directory is owned by the current UID with
// no group/other permissions (`0o700`, rejecting shared directories), inspects
// any existing path with `os.Lstat` so regular files or symlinks are never
// unlinked, probes existing Unix sockets with a 200ms dial to avoid clobbering
// a live daemon, removes only stale sockets, binds the Unix listener, restricts
// socket permissions with `os.Chmod(socketPath, 0o600)`, and wraps accepted
// connections with `peerCredListener` to enforce `SO_PEERCRED` peer UID
// verification. Only a [Server] that successfully bound its socket will unlink
// it during [Server.Shutdown].
//
// JSON POST handlers wrap `r.Body` with `http.MaxBytesReader` (64 KiB) and
// return HTTP 413 (`Request Entity Too Large`) when exceeded. [NewServer] sets
// `ReadHeaderTimeout` to 5 seconds and intentionally leaves `ReadTimeout` and
// `WriteTimeout` unset so long-lived `GET /v1/audit/tail?follow=true` streams
// can remain open indefinitely; [Server.Shutdown] closes an internal shutdown
// signal channel so active follow streams exit promptly instead of stalling
// shutdown.
//
// # Concurrency, timeouts, and contributor notes
//
// [Client] dials exclusively over the Unix socket (ignoring the dummy
// `http://outpost.local` URL host), disables HTTP redirects so 3xx responses do
// not silently rewrite `POST` requests, and applies a 10-second timeout for
// standard unary RPCs and a 60-second timeout for lifecycle RPCs
// (`UpstreamAction`, `Reload`), while [Client.StreamAudit] uses a separate
// untimed `*http.Client` sharing the same `*http.Transport` with a 4 MiB line
// buffer matching `internal/audit`. [Client.StreamAudit] treats context cancellation
// (`ctx.Err() != nil`) as clean termination returning `nil` so
// `outpost audit tail -f` exits cleanly on `SIGINT`/`SIGTERM`.
//
// [Controller] methods are invoked concurrently from `net/http` handler
// goroutines and must be safe for concurrent use.
package control
