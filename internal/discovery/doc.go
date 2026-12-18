// Package discovery implements [multiplexer.ToolGuard] by combining
// Unicode/ANSI metadata sanitization ([sanitizer.SanitizeText],
// [sanitizer.SanitizeJSON]), adversarial schema-to-risk compilation
// ([compiler.CompileTool], [compiler.Registry]), and HMAC TOFU rug-pull
// verification ([tofu.Store]) across MCP `tools/list` and `tools/call`.
//
// # Architecture role
//
// [Guard] bridges `internal/multiplexer`, `internal/compiler`,
// `internal/sanitizer`, and `internal/tofu`:
//   - `internal/daemon`: constructs one [Guard] via [NewGuard] with a shared
//     [compiler.Registry] and persistent [tofu.Store] (or nil when TOFU is
//     disabled) and attaches it via [multiplexer.Multiplexer.SetSecurityHooks].
//   - `internal/multiplexer`: calls [Guard.InspectDiscoveredTools] during
//     `tools/list` sync, calls [Guard.LookupTool] before `tools/call`
//     execution (blocking quarantined tools with `-32010` /
//     `core.ErrCodeTOFURugPull`), and calls [Guard.InvalidateUpstream] on
//     `notifications/tools/list_changed`.
//
// # Discovery & TOFU verification flow
//
// During [Guard.InspectDiscoveredTools], each discovered tool's `name`
// (stripping `\r`, `\n`, and `\t`), description, `inputSchema`, and
// `annotations` are sanitized first so stripped invisible Unicode tags or ANSI
// escapes are neither compiled into tool manifests nor returned to MCP clients.
// Tools whose post-sanitization names are empty/whitespace-only or collide are
// quarantined (and colliding tools have their TOFU pins revoked). Valid
// cleaned fields are compiled into a [compiler.ToolManifest] (stored in
// [compiler.Registry]) and, when a [tofu.Store] is configured, hashed/verified
// via [tofu.Store.VerifyOrPin]. Any TOFU failure (`ErrQuarantined`,
// `ErrRugPull`, or store persistence error) marks the resulting
// [multiplexer.ToolMeta] as `Quarantined`.
//
// # Concurrency and contributor notes
//
// [Guard] guards its internal `colliding` map with a `sync.RWMutex` and
// delegates manifest and pin concurrency control to the thread-safe
// [compiler.Registry] and [tofu.Store].
package discovery
