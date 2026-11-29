// Package hitl implements Outpost's Human-in-the-Loop (HITL) "Yield & Resume"
// circuit breaker for [core.ActionSuspend] decisions, pairing local
// control-plane operator approvals and optional desktop notifications with
// replay-protected RFC 6238 TOTP second-factor verification for
// `TIER_3_DESTRUCTIVE` operations.
//
// # Architecture role
//
// [Gate] bridges runtime request suspension in `internal/multiplexer` with
// operator commands exposed over `internal/control` and `internal/cli`:
//   - `internal/daemon`: constructs one [Gate] via [NewGate] (wiring
//     `getConfig`, [secrets.Vault], [audit.Logger], and `dlp.Redactor.RedactText`
//     as the scrubber), attaches it to `multiplexer.Multiplexer` via
//     `SetSecurityHooks`, delegates `ListApprovals` / `DecideApproval` to
//     [Gate.List] / [Gate.Decide], and updates the vault on reload via
//     [Gate.SetVault].
//   - `internal/multiplexer`: when `interceptor.Pipeline.RunRequest` returns
//     [core.ActionSuspend], blocks the MCP tool-call goroutine inside
//     [Gate.WaitApproval] until an operator approves/denies, the timeout
//     expires, or the caller disconnects.
//   - `internal/control` & `internal/cli`: `GET /v1/approvals` (`outpost
//     approvals ls`) queries [Gate.List] ([control.PendingApprovalView]),
//     `POST /v1/approvals/{id}/decide` (`outpost approve` / `outpost deny`)
//     drives [Gate.Decide], and `outpost totp init` provisions the vault
//     secret using [GenerateTOTPSecret], [VaultTOTPKey], and [FormatOTPAuthURI].
//
// # Yield-and-resume lifecycle & TOTP verification
//
// When [Gate.WaitApproval] suspends a call:
//  1. It scrubs and truncates (1024-byte cap) the call arguments, records a
//     `"SUSPEND"` [audit.Event] when `auditLog` is configured, registers a
//     [control.PendingApprovalView] keyed by a random `apr_<12-hex>` ID, and
//     optionally spawns `notify-send` (`HITLConfig.NotifyDesktop`).
//  2. It blocks waiting on one of three outcomes: an operator decision from
//     [Gate.Decide], expiration of `HITLConfig.Timeout` (default `120s`), or
//     caller `ctx` cancellation (timeout/cancel fail closed with
//     [core.ErrCodeHITLRejected]).
//
// When `requiresOTP && cfg.Security.HITL.RequireTOTPForDestructive` is true,
// approving via [Gate.Decide] verifies a 6-digit RFC 6238 SHA-1 TOTP code
// against [VaultTOTPKey] in [secrets.Vault] using [ReplayProtectedVerifier]
// (`+-1` 30-second step skew, single-use replay rejection). Denying an
// approval never requires a TOTP code so operators can immediately abort
// suspicious calls.
//
// # Concurrency and contributor notes
//
// [Gate] and [ReplayProtectedVerifier] are safe for concurrent use across
// request goroutines and control-plane handlers. `Gate.now` (`time.Now` by
// default) can be overridden in tests for deterministic expiry and TOTP step
// verification.
package hitl
