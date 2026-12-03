---
type: component
title: HITL approvals and TOTP
description: Yield-and-resume Human-in-the-Loop approval gate, fail-closed timeout/disconnect defaults, desktop notifications, CLI/socket workflow, and replay-protected RFC 6238 TOTP.
tags: [hitl, approvals, totp, circuit-breaker, rfc6238]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-2d9891d1b660dae261c1e640
    resource: repo://internal/cli/approvals.go
  - id: openwiki-source-f7662b0397f0d36d42e19796
    resource: repo://internal/hitl/gate.go
  - id: openwiki-source-a580ad33d974cffffcd5b6b2
    resource: repo://internal/hitl/totp.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# HITL approvals and TOTP

`internal/hitl` implements Outpost's "Yield & Resume" circuit breaker. Whenever pre-execution security layers return `core.ActionSuspend` (from an `ask` policy rule, semantic taint/injection escalation, high session risk FSM transition, or fail-mode escalation when the detector sidecar is offline) without being overridden by an `ActionDeny`, [`multiplexer.handleToolsCall`](../../internal/multiplexer/multiplexer.go#L478-L485) pauses the live JSON-RPC request inside [`hitl.Gate.WaitApproval`](../../internal/hitl/gate.go#L129-L286) while keeping other concurrent agent requests flowing.

## Yield-and-resume suspension (`hitl.Gate`)

[`hitl.NewGate`](../../internal/hitl/gate.go#L68-L79) wires `getConfig`, the encrypted secret `vault`, `auditLog`, an optional DLP `scrubber` (`dlpRedactor.RedactText` in [`daemon.go#L268`](../../internal/daemon/daemon.go#L268)), and a replay-protected TOTP verifier.

When [`Gate.WaitApproval`](../../internal/hitl/gate.go#L129-L286) executes:

1. **Timeout, scrubbing & cap ([`gate.go#L148-L214`](../../internal/hitl/gate.go#L148-L214)):** Resolves `security.hitl.timeout` (default `120s`), runs `scrubber` and `sanitizer.SanitizeText` across `call.Arguments` and `reason`, truncates previews on a UTF-8 boundary to `1024` bytes, rejects new requests if `g.pending` reaches `256` (`maxPendingApprovals`), generates an ID (`apr_<12 hex chars>` via `newApprovalID`), and computes `RequiresOTP = requiresOTP && cfg.Security.HITL.RequireTOTPForDestructive`.
2. **Registration & `SUSPEND` audit ([`gate.go#L213-L247`](../../internal/hitl/gate.go#L213-L247)):** Registers a buffered `approvalResult` channel in `g.pending` (cleaned up on return via `defer`), emits a `SUSPEND` audit event, and optionally spawns `notify-send -u critical` if `notify_desktop: true` ([`sendDesktopNotification`](../../internal/hitl/gate.go#L431-L446)).
3. **Fail-closed wait ([`gate.go#L249-L286`](../../internal/hitl/gate.go#L249-L286)):** Blocks on three outcomes:
   - Explicit operator decision from `Decide`: `approved == true` returns `ActionAllow`; `approved == false` returns `ActionDeny` with `core.ErrCodeHITLRejected` (`-32013`).
   - Timer expiry (`<-timer.C`): fails closed with `ActionDeny` (`-32013`) and timeout reason.
   - Caller HTTP/context cancellation (`<-ctx.Done()`): fails closed with `ActionDeny` (`-32013`).

## Operator inspection and decision flow

[`Gate.List`](../../internal/hitl/gate.go#L305-L333) returns pending [`control.PendingApprovalView`](../../internal/control/types.go#L90-L106) records sorted by creation timestamp over `GET /v1/approvals`.

[`Gate.Decide`](../../internal/hitl/gate.go#L335-L418) (backed by `POST /v1/approvals/{id}/decide`) verifies `id` exists in `g.pending`. If `approve && entry.view.RequiresOTP`, it validates `otpCode` via [`ReplayProtectedVerifier.Verify`](../../internal/hitl/totp.go#L128-L173) **before** unblocking `entry.ch`, so a wrong or missing TOTP leaves the tool call suspended so the operator can retry with a valid code ([`hitl_test.go`](../../internal/hitl/hitl_test.go)).

On the CLI ([`internal/cli/approvals.go#L19-L206`](../../internal/cli/approvals.go#L19-L206)):
- `outpost approvals [ls]` lists pending approvals with redacted, terminal-escaped arguments and `[OTP REQUIRED]` indicators.
- `outpost approve <approval-id> [--otp <code>]` and `outpost deny <approval-id> [--reason "..."]` unblock suspended requests.
- `outpost totp init [--force] [--account <label>]` generates a 160-bit Base32 secret ([`GenerateTOTPSecret`](../../internal/hitl/totp.go#L31-L43)), stores it in the encrypted vault under [`VaultTOTPKey`](../../internal/hitl/totp.go#L22) (`__outpost_totp_secret`), refusing to overwrite without `--force`, and prints an `otpauth://totp/Outpost:<account>` URI via [`FormatOTPAuthURI`](../../internal/hitl/totp.go#L45-L59).

## Replay-protected RFC 6238 TOTP

[`totp.go`](../../internal/hitl/totp.go#L61-L173) implements standard 6-digit HMAC-SHA1 30-second RFC 6238 OTPs (`hotp`, `ComputeCode`) with two security properties:
- Validates across a `±1` step skew window (`curStep-1` to `curStep+1`) using `subtle.ConstantTimeCompare`.
- [`ReplayProtectedVerifier`](../../internal/hitl/totp.go#L112-L173) records every accepted `(step, code)` pair in `v.used`, pruning entries older than `curStep - 5`, and rejects any second use of an already-accepted code within the same validity window (`"TOTP code already used (replay rejected)"`).

## See also

- [Control plane](control-plane.md) — `/v1/approvals` endpoints and `64 KiB` body limit.
- [Authorization and policy](authorization.md) — `ask` policy action and `Pipeline` precedence (`ActionDeny > ActionSuspend`).
- [Taint tracking and session risk](taint-and-session-risk.md) — taint and FSM escalation triggers for HITL.
