// Package interceptor provides the pre- and post-execution security pipeline
// and per-client tool authorization policy evaluation.
//
// Pipeline executes Interceptor hooks in order on requests (failing closed on
// ActionDeny and latching ActionSuspend) and in reverse onion order on
// responses. EvaluatePolicyWithTier enforces glob rules, max_tier caps, and
// allow/ask/deny defaults.
package interceptor
