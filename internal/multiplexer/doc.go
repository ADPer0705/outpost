// Package multiplexer routes MCP JSON-RPC 2.0 requests across supervised
// upstream servers and orchestrates discovery pinning, security pipeline
// interception, HITL yield-and-resume approvals, and signed audit logging.
//
// # Architecture role
//
// [Multiplexer] sits at the center of Outpost's request/response data plane:
//   - `internal/daemon`: constructs one [Multiplexer] via [New], attaches
//     `discovery.Guard` ([ToolGuard]), `hitl.Gate` ([ApprovalWaiter]), and
//     `dlp.Redactor.RedactText` ([Multiplexer.SetReasonScrubber]), and wires it
//     into `ingress.HTTPHandler`.
//   - `internal/ingress`: forwards every authenticated JSON-RPC request and
//     notification into [Multiplexer.HandleMessage].
//   - [supervisor.Supervisor]: supplies healthy/auto-started
//     [transport.UpstreamTransport] instances via `GetTransport`, lists
//     configured upstreams via `UpstreamNames`, updates tool counts via
//     `SetToolCount`, and forwards notifications via `BroadcastNotification`.
//   - [interceptor.Pipeline]: evaluates pre-execution (`RunRequest`) and
//     post-execution (`RunResponse`) security stages around every `tools/call`.
//   - `internal/discovery` & `internal/hitl`: implement [ToolGuard] and
//     [ApprovalWaiter] without introducing import cycles.
//   - [audit.Logger]: records `ALLOW`, `DENY`, and `ERROR` [audit.Event]
//     entries on discovery quarantines, tool calls, and rogue server-initiated
//     RPC rejections.
//
// # Request routing, discovery, and security flow
//
// [Multiplexer.HandleMessage] handles:
//   - `initialize` and `ping`: answered directly by the gateway (`2024-11-05`).
//   - Notifications (no ID): only `notifications/roots/list_changed` and
//     `notifications/progress` are broadcast via `Supervisor` (all other
//     notifications are ignored).
//   - `tools/list`: fans out across all configured upstreams in parallel, runs
//     `ToolGuard.InspectDiscoveredTools` (sanitization, risk compilation, TOFU
//     pinning), hides quarantined tools, filters per-client access with
//     [interceptor.EvaluatePolicyWithTier], namespaces each tool as
//     `<upstream>__<tool>`, and returns tools sorted deterministically by name.
//   - `tools/call`: parses `<upstream>__<tool>`, resolves IFC trust/sensitivity
//     lattice labels, lazily syncs `ToolGuard` if needed, blocks quarantined
//     TOFU pins ([core.ErrCodeTOFURugPull]), runs `Pipeline.RunRequest`, yields
//     on [core.ActionSuspend] via [ApprovalWaiter], replays validated
//     `idempotency_cached_result` hits, forwards unprefixed calls with any
//     pipeline-mutated `callCtx.Arguments` and a `45s` timeout (re-initializing
//     once on [transport.ErrSessionExpired]), and runs `Pipeline.RunResponse`.
//     All denial and error reasons are scrubbed via the registered reason
//     scrubber before reaching either [audit.Logger] or the client JSON-RPC
//     error payload.
//
// # Upstream session isolation & concurrency
//
// Each active [transport.UpstreamTransport] gets an `upstreamSession` running
// a dedicated `readLoop` that correlates integer JSON-RPC IDs (`atomic.Int64`),
// invalidates `ToolGuard` on `notifications/tools/list_changed`, and strictly
// rejects server-initiated RPC requests (`-32015`) out-of-band under a bounded
// concurrency cap (`maxConcurrentServerReqs`) so a rogue upstream cannot flood
// goroutines or spoof responses onto in-flight client call IDs.
package multiplexer
