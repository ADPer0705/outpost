// Package interceptor provides Outpost's pre- and post-execution onion
// security pipeline ([Pipeline], [Interceptor]) and per-client tool
// authorization policy engine ([PolicyInterceptor], [EvaluatePolicy],
// [EvaluatePolicyWithTier]).
//
// # Architecture role
//
// `internal/interceptor` defines the common [Interceptor] and [ConfigProvider]
// contracts shared across the proxy without introducing import cycles:
//   - `internal/daemon`: constructs [Pipeline] via [NewPipeline] using a
//     hot-reloadable [ConfigProvider] (`getConfig`) and wires seven stages in
//     request order (`rateLimit -> policy -> argInspector -> taint ->
//     sessionFSM -> dlpRedactor -> sanitizer`).
//   - `internal/multiplexer`: executes `Pipeline.RunRequest` before forwarding
//     a tool call to an upstream (handing [core.ActionSuspend] off to
//     `internal/hitl`), executes `Pipeline.RunResponse` in reverse order on the
//     upstream reply, and calls [EvaluatePolicyWithTier] during `tools/list`
//     to hide denied tools from clients.
//   - `internal/ingress`: reuses [ConfigProvider] for live HTTP server settings.
//   - `internal/cli`: `outpost policy check` calls [EvaluatePolicy] to dry-run
//     client/upstream/tool authorization rules offline from `outpost.yaml`.
//
// # Onion pipeline & verdict precedence
//
// [Pipeline.RunRequest] evaluates interceptors in registration order with
// strict security precedence:
//   - [core.ActionDeny]: short-circuits immediately and rejects the call.
//   - [core.ActionSuspend]: latches the suspension (OR-ing `RequiresOTP`,
//     preserving the first non-zero `Code`, and joining reasons) while continuing
//     to run remaining deterministic validators so a later [core.ActionDeny]
//     always overrides an interactive HITL prompt.
//   - [core.ActionMutate]: records `<name>:<reason>` in `call.Mutations` and
//     continues.
//   - [core.ActionAllow] (or empty action): passes through to the next stage.
//
// [Pipeline.RunResponse] evaluates interceptors in reverse registration order
// (`sanitizer -> dlpRedactor -> sessionFSM -> taint -> rateLimit`), allowing
// mutators such as Unicode/ANSI sanitization and DLP secret redaction to
// compose sequentially while short-circuiting immediately on [core.ActionDeny].
//
// # Policy evaluation semantics
//
// [EvaluatePolicyWithTier] maps `clientID` to its configured
// [config.ClientConfig.PolicyProfile], scans `profile.Rules` in order using
// glob matching on `Upstream` and `Tools`, enforces optional `MaxTier` caps
// against the tool's compiled [core.BlastRadius] (failing closed on invalid
// `max_tier` values), and falls back to `profile.Default` (defaulting to
// `"deny"` when unrecognized). [PolicyInterceptor] translates `"ask"` rules into
// [core.ActionSuspend], setting `RequiresOTP` when `call.CompiledTier ==
// core.Tier3Destructive`.
package interceptor
