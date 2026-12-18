// Package compiler adversarially infers a tool's verified [core.BlastRadius]
// tier (TIER_0_READ through TIER_3_DESTRUCTIVE) and ExfilSink flag from its
// name, description, JSON Schema, and upstream transport/network capabilities,
// flagging misleading server annotations.
//
// # Architecture role
//
// compiler depends only on internal/config, internal/core, and the Go standard
// library. It sits at the discovery-to-enforcement boundary:
//   - internal/daemon wires a single [Registry] into `discovery.NewGuard` at
//     startup (`daemon.New`).
//   - internal/discovery (`Guard.InspectDiscoveredTools`) sanitizes incoming
//     tool metadata via `internal/sanitizer`, calls [CompileTool], caches the
//     resulting [ToolManifest] in [Registry], and projects `Tier`, `ExfilSink`,
//     and `LyingHint` into `multiplexer.ToolMeta` and `internal/tofu` pins.
//   - internal/multiplexer looks up compiled metadata via `Guard.LookupTool` on
//     `tools/call` (triggering lazy upstream sync on a cache miss), populates
//     `CallContext.CompiledTier`, `CallContext.ExfilSink`, and
//     `CallContext.Labels["lying_hint"]`, and clears stale entries via
//     `Guard.InvalidateUpstream` when an upstream emits
//     `notifications/tools/list_changed`.
//   - Downstream runtime enforcement consumes those compiled attributes:
//     internal/interceptor (`EvaluatePolicyWithTier` `max_tier` caps and
//     OTP requirement on `TIER_3_DESTRUCTIVE`), internal/inspector
//     (`ArgInspector` path, read-only SQL, and shell-metachar checks),
//     internal/ratelimit (idempotency caching on `TIER_1_WRITE`+),
//     internal/taint (IFC sink & semantic MaxSim checks on `ExfilSink` or
//     `TIER_1_WRITE`+), internal/session (Quarantine, Lethal Trifecta IFC gate,
//     post-untrusted `ExfilSink` call budget, Elevated escalation, and +25
//     monotonic risk score on `lying_hint`), internal/hitl (approval context),
//     and internal/tofu / internal/control / internal/cli (`outpost tofu`).
//
// # Compilation pipeline & invariants
//
//   - Three-stage static pass: [CompileTool] evaluates (1) `Tier` via
//     highest-rank-wins across tokenized name, JSON Schema property/format
//     tokens, and select description keywords; (2) `ExfilSink` orthogonally
//     from upstream transport/sandbox posture and sink tokens; and (3)
//     `LyingHint` by comparing compiled facts against `readOnlyHint` and
//     `destructiveHint`.
//   - Sanitization precondition: [CompileTool] does not invoke
//     `internal/sanitizer`; callers must pass pre-sanitized description,
//     `inputSchema`, and `annotations` (as `discovery.Guard` does) so hidden
//     Unicode tags or ANSI escapes cannot mask or spoof tokens.
//   - Read-named SQL exception: `query`, `read_query`, `select_*`, and
//     `read_sql*` tools stay `TIER_0_READ` for `"sql"` in `nameTokens` and
//     `"sql"`/`"statement"` schema params so `inspector.ArgInspector` enforces
//     read-only SQL statements per call rather than over-tiering read-only
//     database tools. Non-SQL exec tokens in the tool name (e.g.,
//     `read_sql_shell`, `select_bash`) and `"raw_sql"` params still escalate to
//     `TIER_2_EXEC`.
//   - Sandbox-aware exfiltration detection: `streamable_http` upstreams and
//     sandboxes with `Network: true` always set `ExfilSink = true` (even for
//     `TIER_0_READ` search/fetch tools). Isolated `stdio` sandboxes
//     (`Sandbox.Enabled && !Sandbox.Network`) keep `ExfilSink = false` even
//     when sink tokens appear; unsandboxed tools with `Tier >= TIER_2_EXEC`
//     unconditionally set `ExfilSink = true`, and lower-tier unsandboxed tools
//     fall back to `sinkTokens`.
//   - Tokenizer & schema traversal bounds: `tokenize` splits on
//     non-alphanumeric runes, camelCase boundaries (`"rawSQL"` ->
//     `["raw","sql"]`), and acronym-to-word transitions (`"SQLQuery"` ->
//     `["sql","query"]`) while preserving all-caps words (`"DELETE_FILE"` ->
//     `["delete","file"]`), and tokenizes compound JSON Schema `format` values
//     (e.g., `uri-reference`, `idn-email`) into `paramTokenSet`.
//     `walkSchemaNode` walks `properties`, `$defs`, `definitions`,
//     `patternProperties`, `dependentSchemas`, `additionalProperties`, `if`,
//     `then`, `else`, `not`, `items` (object or tuple array), `prefixItems`,
//     `anyOf`, `oneOf`, `allOf`, and `format` up to depth 12
//     (`depth > maxSchemaDepth` stops).
//   - Ephemeral cache: [Registry] is a nil-safe, concurrency-safe in-memory
//     nested map partitioned by `(upstream, tool)` (not persisted across
//     restarts; rebuilt on `tools/list` or first `tools/call`), avoiding
//     delimiter prefix collisions during [Registry.InvalidateUpstream].
//     [Registry.Put] and [Registry.Get] clone `ToolManifest` pointer and slice
//     fields for caller isolation. `ToolManifest.DeclaredReadOnly`,
//     `ToolManifest.DeclaredDestructive`, and `ToolManifest.Reasons` stay on
//     the cached manifest for diagnostics and are not copied to
//     `multiplexer.ToolMeta` or `tofu.Record`.
package compiler
