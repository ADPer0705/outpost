// Package daemon wires together and runs the Outpost MCP security gateway.
//
// # Architecture role
//
// [Daemon] is Outpost's runtime composition root, launched by `internal/cli`
// (`outpost serve`) via [New] and [Daemon.Run]. Source files are split between
// lifecycle and pipeline wiring (`daemon.go`) and the [control.Controller]
// administration plane (`controller.go`):
//   - Configuration & secrets: loads `outpost.yaml` ([config.Load]), enforces
//     [preflight.CheckConfig] when `security.strict_audit_boot` is enabled
//     (honoring `security.accepted_risks` waivers), and opens the AES-256-GCM
//     vault ([secrets.OpenVault]).
//   - Cryptography & storage: initializes optional Ed25519 audit signing
//     ([audit.LoadOrCreateSigner], [audit.NewSignedLogger]) and HMAC-signed
//     TOFU pins ([tofu.OpenStore] using an HKDF subkey).
//   - ML & security subsystems: starts the pure-Go in-process semantic detector
//     ([detector.NewService]), DLP vault/pattern redaction ([dlp.NewRedactor]),
//     two-tier taint tracking ([taint.Store]), session IFC/risk FSM
//     ([session.Manager] wired with `taintStore.ResetSession` on reset), HITL
//     approvals & TOTP ([hitl.Gate]), OAuth broker ([broker.Manager]), and
//     sandbox shim hooks ([sandbox.Manager]).
//   - Pipeline & servers: composes the seven-stage onion [interceptor.Pipeline]
//     (forward request order: `rateLimit -> policy -> argInspector -> taint ->
//     sessionFSM -> dlpRedactor -> sanitizer`; reverse response order),
//     wires [multiplexer.Multiplexer] with [discovery.Guard] and [hitl.Gate],
//     mounts [ingress.HTTPHandler] on the HTTP server, and serves
//     [control.Server].
//
// # Lifecycle & hot reload
//
// [Daemon.Run] binds the TCP listener before launching eager upstreams or
// emitting the `listening` event, handles `SIGINT`/`SIGTERM` cancellation and
// `SIGHUP` reloads, and performs idempotent cleanup via [Daemon.Close].
// [Daemon.Reload] reloads configuration and vault secrets live across
// [dlp.Redactor], [hitl.Gate], [broker.Manager], [discovery.Guard]
// (`InvalidateAll`), `Daemon.cfg`, and [supervisor.Supervisor] without dropping
// active HTTP/Unix listeners; listen address, socket path, TOFU store, and
// audit log destinations remain fixed for the lifetime of the process.
//
// # Concurrency and contributor notes
//
// All [control.Controller] methods on [Daemon] are safe for concurrent use by
// HTTP control-plane goroutines and `SIGHUP` signal handlers.
package daemon
