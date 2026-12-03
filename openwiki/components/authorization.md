---
type: component
title: Authorization and policy
description: Per-client access policy profiles, first-match glob rules, fail-closed BlastRadius max_tier caps, interactive ask prompts, and the multi-interceptor pipeline precedence model.
tags: [authorization, policy, rbac, interceptor, pipeline, blast-radius]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-3b25d5e2242cba34aedba12a
    resource: repo://internal/cli/policy.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Authorization and policy

Outpost separates tool authorization (`EvaluatePolicyWithTier` in [`internal/interceptor/policy.go`](../../internal/interceptor/policy.go)) from cross-layer request/response enforcement (`Pipeline` in [`internal/interceptor/pipeline.go`](../../internal/interceptor/pipeline.go)). Both tools discovery (`tools/list`) and tool execution (`tools/call`) share the same policy evaluator, while `tools/call` also traverses the ordered interceptor pipeline before acquiring any upstream session.

## Policy profile and rule resolution

[`EvaluatePolicyWithTier`](../../internal/interceptor/policy.go#L34-L147) (and its tierless wrapper [`EvaluatePolicy`](../../internal/interceptor/policy.go#L18-L20)) evaluates access in four deterministic steps:

1. **Client lookup ([`policy.go#L47-L67`](../../internal/interceptor/policy.go#L47-L67)):** Finds the first `auth.clients` entry matching `clientID` and extracts its `policy_profile`. A missing client or empty `policy_profile` immediately returns `Allowed: false`, `Action: "deny"`, with reason `unknown client %q` or `client %q has no policy profile`.
2. **Profile lookup ([`policy.go#L69-L77`](../../internal/interceptor/policy.go#L69-L77)):** Resolves the named key from `policies`. If absent, returns `Allowed: false`, `Action: "deny"`, with reason `policy profile %q not defined`.
3. **Ordered glob matching & `max_tier` enforcement ([`policy.go#L79-L133`](../../internal/interceptor/policy.go#L79-L133)):** Iterates `profile.Rules` in declaration order. The first rule where `matchGlob(rule.Upstream, upstream)` and any `pattern` in `rule.Tools` match determines the outcome (`"*"` short-circuits; other patterns use [`matchGlob`](../../internal/interceptor/policy.go#L149-L178), which performs rune-based `*`/`?` glob matching where `*` matches any sequence of runes including `/`). Before honoring `"allow"` or `"ask"`:
   - If `rule.MaxTier != ""`, `core.ParseBlastRadius(rule.MaxTier)` must succeed; invalid values fail closed (`Allowed: false`, `Action: "deny"`, reason `invalid policy max_tier %q (failing closed)`).
   - If `compiledTier != ""` and `compiledTier.Rank() > maxT.Rank()`, the rule denies (`compiled tier %s exceeds max_tier %s`), blocking lying servers whose self-reported hints downplay execution/destructive arguments.
   - Recognized rule actions are `"allow"` and `"ask"` (`Allowed: true`); any other value normalizes to `"deny"` (`Allowed: false`).
4. **Profile default fallback ([`policy.go#L135-L146`](../../internal/interceptor/policy.go#L135-L146)):** When no rule matches, `profile.Default` is checked case-insensitively: `"allow"` or `"ask"` permit (`Allowed: true`), and every other value falls back to `"deny"`.

Both live `tools/call` traffic and [`PolicyInterceptor.OnRequest`](../../internal/interceptor/pipeline.go#L232-L261) run `EvaluatePolicyWithTier` against the compiler-verified `call.CompiledTier`. When `res.Action == "ask"`, `PolicyInterceptor` converts the decision into `core.ActionSuspend`, requiring TOTP verification (`RequiresOTP: true`) whenever `call.CompiledTier == core.Tier3Destructive`.

## Enforcement in `tools/list` and `tools/call`

- **`tools/list` filtering ([`multiplexer.go#L359-L374`](../../internal/multiplexer/multiplexer.go#L359-L374)):** Quarantined TOFU entries are skipped first, then `EvaluatePolicyWithTier` evaluates `(clientID, upstream, tool, meta.Tier)` before adding the `<upstream>__<tool>` prefix. Unauthorized tools are omitted completely, making them indistinguishable from nonexistent tools. Note that `"ask"` (`Allowed: true`) remains discoverable in `tools/list` so agents can attempt the call and trigger HITL approval.
- **`tools/call` pre-execution ([`multiplexer.go#L477-L494`](../../internal/multiplexer/multiplexer.go#L477-L494)):** Policy and every other request interceptor run in `m.pipeline.RunRequest(ctx, callCtx)` **before** any supervisor/session acquisition or on-demand upstream launch. Denied calls record a `DENY` audit event and return JSON-RPC error `-32001` (`core.ErrCodeAuthOrPolicy`) without starting the upstream process.

## Multi-interceptor pipeline precedence

[`Pipeline`](../../internal/interceptor/pipeline.go#L50-L202) coordinates heterogeneous security layers across request and response hooks:

- **Request precedence (`Deny > Suspend > Mutate > Allow`, [`pipeline.go#L81-L139`](../../internal/interceptor/pipeline.go#L81-L139)):**
  - `ActionDeny` short-circuits the loop immediately and overrides everything.
  - `ActionMutate` appends `ic.Name() + ":" + dec.Reason` to `call.Mutations` and continues evaluating subsequent interceptors.
  - `ActionSuspend` latches `hasSuspend = true` (combining `RequiresOTP` via OR, keeping the first non-zero error code, and joining suspend reasons) **without short-circuiting**, so downstream deterministic validators (such as deep argument inspection or taint checks) can still emit a hard `ActionDeny` instead of prompting the user for a known exploit.
- **Reverse-order onion response chain ([`pipeline.go#L164-L202`](../../internal/interceptor/pipeline.go#L164-L202)):** `RunResponse` executes interceptors in reverse registration order, short-circuiting immediately on `ActionDeny` and composing `ActionMutate` results across layers (for example, Unicode/ANSI sanitization followed by Vault DLP redaction).

## Dry-run simulation via CLI

[`outpost policy check <client-id> <upstream> <tool>`](../../internal/cli/policy.go#L25-L60) loads the YAML configuration from disk (`--config`) and calls [`interceptor.EvaluatePolicy`](../../internal/interceptor/policy.go#L18-L20) directly, printing `ALLOW`, `ASK`, or `DENY` along with the resolved `profile`, `rule`, and `reason` (or raw JSON via `--json`). Note that because no `tools/list` schema is compiled offline, CLI `policy check` passes an empty `compiledTier` (`""`) so `rule.MaxTier` syntax validation runs without comparing against a compiled schema tier (emitting a stderr warning when the matched rule specifies `max_tier`).

## See also

- [Request lifecycle](../architecture/request-lifecycle.md) — full order of `Pipeline` stages in `daemon.New`.
- [Discovery and TOFU](discovery-and-tofu.md) — how `CompiledTier` and `BlastRadius` are derived from `inputSchema`.
- [HITL approvals](hitl-approvals.md) — how `ActionSuspend` waits on `/v1/approvals` and optional TOTP.
