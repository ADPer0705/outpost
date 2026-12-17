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
//     `internal/hitl`), executes `Pipeline.RunResponse` in reverse order on
//     upstream replies, and calls [EvaluatePolicyWithTier] during `tools/list`
//     to hide denied tools from clients.
//   - `internal/ingress`: reuses [ConfigProvider] for live HTTP server config.
//   - `internal/cli`: `outpost policy check` calls [EvaluatePolicy] to dry-run
//     client/upstream/tool authorization rules offline from `outpost.yaml`.
//
// # Onion pipeline & verdict precedence
//
// [Pipeline.RunRequest] evaluates interceptors in registration order with
// strict fail-closed precedence:
//   - [core.ActionDeny]: short-circuits immediately and rejects the call.
//   - Any unhandled action: fails closed immediately with [core.ActionDeny]
//     ([core.ErrCodeAuthOrPolicy]).
//   - [core.ActionSuspend]: latches the suspension (OR-ing `RequiresOTP`,
//     preserving the first non-zero `Code`, and joining reasons) while
//     remaining deterministic validators run so a later [core.ActionDeny]
//     always overrides an interactive HITL prompt.
//   - [core.ActionMutate]: records `<name>` (or `<name>:<reason>`) and
//     continues.
//   - [core.ActionAllow] (or empty action): passes through to the next stage.
//
// [Pipeline.RunResponse] evaluates interceptors in reverse registration order
// (`sanitizer -> dlpRedactor -> sessionFSM -> taint -> rateLimit`), allowing
// mutators such as Unicode/ANSI sanitization and DLP secret redaction to
// compose sequentially while failing closed immediately on [core.ActionDeny] or
// unhandled actions (including [core.ActionSuspend]).
//
// # Policy evaluation semantics
//
// [EvaluatePolicyWithTier] maps `clientID` to its configured
// [config.ClientConfig.PolicyProfile], scans `profile.Rules` in order using
// rune-based `*`/`?` glob matching (where `*` matches `/` as well) on
// `Upstream` and `Tools`, enforces optional `MaxTier` caps against the tool's
// compiled [core.BlastRadius] (failing closed on nil config, empty targets,
// missing/undefined profiles, or invalid `max_tier`/`compiledTier` values),
// and falls back to `profile.Default` (defaulting to `"deny"` when
// unrecognized). [PolicyInterceptor] translates `"ask"` rules into
// [core.ActionSuspend] (setting `RequiresOTP` when compiled as
// [core.Tier3Destructive]) and fails closed at runtime if a matched `max_tier`
// rule lacks a compiled tier.
package interceptor
