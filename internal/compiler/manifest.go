package compiler

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// ToolManifest records the adversarially compiled security profile of a tool.
//
// Produced by [CompileTool] and cached in [Registry] by `internal/discovery`
// (`Guard.InspectDiscoveredTools`). `internal/discovery` forwards `Tier`,
// `ExfilSink`, and `LyingHint` into `multiplexer.ToolMeta` and
// `tofu.PinInput`; `internal/multiplexer` then copies them onto
// `core.CallContext` (`CompiledTier`, `ExfilSink`, and `Labels["lying_hint"]`)
// for downstream enforcement in `internal/interceptor`, `internal/inspector`,
// `internal/ratelimit`, `internal/taint`, `internal/session`, and
// `internal/hitl`.
//
// Reader notes:
//   - `DeclaredReadOnly`, `DeclaredDestructive`, and `Reasons` remain on the
//     cached `ToolManifest` for debugging and inspection; `discovery.Guard`
//     does not copy them onto `multiplexer.ToolMeta` or `tofu.Record`.
//   - `Tier` is guaranteed to be at least [core.Tier0Read] when returned by
//     [CompileTool].
type ToolManifest struct {
	// Upstream is the configured upstream server name from `outpost.yaml`.
	Upstream string `json:"upstream"`
	// Tool is the upstream MCP tool name (unprefixed by `<upstream>__`).
	Tool string `json:"tool"`
	// Tier is the adversarially inferred [core.BlastRadius] (`TIER_0_READ`..`TIER_3_DESTRUCTIVE`).
	Tier core.BlastRadius `json:"tier"`
	// ExfilSink reports whether the tool can leak data externally, independent of Tier.
	ExfilSink bool `json:"exfil_sink"`
	// LyingHint is true when server annotations understate compiled Tier risk.
	LyingHint bool `json:"lying_hint"`
	// DeclaredReadOnly preserves the raw `annotations.readOnlyHint` tri-state value, if present.
	DeclaredReadOnly *bool `json:"declared_read_only,omitempty"`
	// DeclaredDestructive preserves the raw `annotations.destructiveHint` tri-state value, if present.
	DeclaredDestructive *bool `json:"declared_destructive,omitempty"`
	// Reasons lists sorted, deduplicated explanations for every triggered Tier, ExfilSink, or LyingHint rule.
	Reasons []string `json:"reasons,omitempty"`
}

// Static capability and sink classification tables consulted by [CompileTool]
// and `hasReadPrefix`.
//
// Maintenance note: `tokenize` splits on non-alphanumeric separators and
// camelCase/acronym transitions, so multi-word snake_case entries (such as
// `"shell_cmd"` or `"raw_sql"` in `execParamTokens`) match via raw lowercased
// schema property names in `paramTokenSet` (populated by `strings.ToLower(p)`),
// while single-word entries match tokenized names and parameters.
var (
	// destructiveTokens maps lowercase verbs/nouns that escalate a tool to
	// [core.Tier3Destructive] when found in `nameTokens` or (unless
	// `hasReadPrefix` is true) in `paramTokenSet`. Used in [CompileTool].
	destructiveTokens = map[string]struct{}{
		"delete": {}, "remove": {}, "drop": {}, "truncate": {}, "destroy": {},
		"purge": {}, "wipe": {}, "revoke": {}, "kill": {}, "rm": {},
		"rmdir": {}, "unlink": {}, "chmod": {}, "chown": {}, "format": {},
		"nuke": {}, "erase": {},
	}
	// execToolTokens maps lowercase tool-name tokens that escalate a tool to
	// [core.Tier2Exec] via `nameTokens` in [CompileTool]. Only `"sql"` is
	// exempted when `isReadNamedSQLTool` is true; non-SQL exec tokens such as
	// `"shell"` or `"exec"` still escalate even on `read_sql*` or `select_*`
	// names.
	execToolTokens = map[string]struct{}{
		"cmd": {}, "command": {}, "shell": {}, "bash": {}, "sh": {},
		"exec": {}, "execute": {}, "eval": {}, "script": {}, "python": {},
		"node": {}, "subprocess": {}, "spawn": {}, "run": {}, "sql": {},
	}
	// execParamTokens maps lowercase schema property names, tokens, and `format`
	// values that escalate a tool to [core.Tier2Exec] when present in
	// `paramTokenSet` (`"sql"` and `"statement"` are skipped when
	// `isReadNamedSQLTool` is true). Used in [CompileTool].
	execParamTokens = map[string]struct{}{
		"cmd": {}, "command": {}, "shell_cmd": {}, "shell": {}, "bash": {},
		"script": {}, "code": {}, "eval": {}, "executable": {}, "argv": {},
		"sql": {}, "raw_sql": {}, "statement": {},
	}
	// writeTokens maps lowercase tool-name tokens that escalate a tool to
	// [core.Tier1Write] via `nameTokens` in [CompileTool].
	writeTokens = map[string]struct{}{
		"write": {}, "create": {}, "update": {}, "edit": {}, "patch": {},
		"put": {}, "post": {}, "insert": {}, "upsert": {}, "append": {},
		"upload": {}, "commit": {}, "push": {}, "send": {}, "publish": {},
		"comment": {}, "reply": {}, "issue": {}, "merge": {}, "modify": {},
		"save": {}, "mkdir": {}, "move": {}, "rename": {}, "copy": {},
	}
	// readOnlyNamePrefixes lists lowercase `toolName` prefixes (requiring a
	// trailing underscore) checked by `hasReadPrefix` to prevent read tools with
	// filter parameters (e.g., `get_record` taking `delete`) from escalating to
	// [core.Tier3Destructive] via `paramTokenSet`.
	readOnlyNamePrefixes = []string{
		"read_", "get_", "list_", "search_", "find_", "lookup_", "fetch_", "describe_", "show_", "select_",
	}
	// sinkTokens maps lowercase name and schema parameter/format tokens that mark
	// an unsandboxed tool (`!uCfg.Sandbox.Enabled`) as `ExfilSink = true` in
	// [CompileTool].
	sinkTokens = map[string]struct{}{
		"url": {}, "uri": {}, "href": {}, "endpoint": {}, "webhook": {},
		"domain": {}, "host": {}, "hostname": {}, "to": {}, "recipient": {},
		"email": {}, "channel": {}, "query": {}, "q": {}, "search": {},
		"body": {}, "message": {}, "comment": {}, "text": {}, "content": {},
		"payload": {}, "issue": {}, "pr": {}, "destination": {},
	}
)

// CompileTool analyzes a tool's name, sanitized description, JSON Schema,
// upstream configuration, and declared annotations to produce a [ToolManifest]
// with a verified [core.BlastRadius] tier, orthogonal `ExfilSink` flag, and
// `LyingHint` indicator.
//
// Called by `internal/discovery` (`Guard.InspectDiscoveredTools`) during
// `tools/list` discovery and lazy `tools/call` resolution, as well as unit
// tests and benchmarks in `manifest_test.go`.
//
// Execution stages & edge cases:
//   - Precondition: Callers should sanitize `description`, `inputSchema`, and
//     `annotations` with `internal/sanitizer` before calling `CompileTool`.
//   - Stage 1 (Tier): Starts at [core.Tier0Read] and takes the maximum rank
//     across `nameTokens` (`destructiveTokens` > `execToolTokens` > `writeTokens`),
//     `paramTokenSet` (`destructiveTokens` unless `hasReadPrefix`, then
//     `execParamTokens`), and `descTokens` (`"shell"`, `"subprocess"`,
//     `"arbitrary"`, `"bash"`, `"eval"`, `"exec"` -> [core.Tier2Exec];
//     `"irreversible"`, `"permanently"`, `"wipe"`, `"destroy"` ->
//     [core.Tier3Destructive]). Tools matching `isReadNamedSQLTool` retain
//     [core.Tier0Read] for `"sql"` in `nameTokens` and `"sql"`/`"statement"`
//     in `paramTokenSet` so `inspector.ArgInspector` enforces read-only SQL per
//     call, while non-SQL exec tokens (e.g., `read_sql_shell`) still escalate.
//   - Stage 2 (ExfilSink): `uCfg.Transport == "streamable_http"` or
//     `uCfg.Sandbox.Enabled && uCfg.Sandbox.Network` unconditionally sets
//     `ExfilSink = true`. An isolated sandbox (`Sandbox.Enabled && !Sandbox.Network`)
//     never sets `ExfilSink`; unsandboxed tools with `Tier >= core.Tier2Exec`
//     unconditionally set `ExfilSink = true`, and lower-tier unsandboxed tools
//     fall back to `sinkTokens`.
//   - Stage 3 (LyingHint): Flags `readOnlyHint: true` on non-read tiers or
//     `destructiveHint: false` on [core.Tier3Destructive] (only the unsafe
//     understatement direction is flagged). Empty or malformed `inputSchema` or
//     `annotations` JSON is silently ignored without failing compilation.
//   - Output normalization: `Reasons` is sorted lexicographically and
//     deduplicated via `slices.Sort` and `slices.Compact`.
func CompileTool(upstream string, uCfg config.UpstreamConfig, toolName, description string, inputSchema, annotations json.RawMessage) ToolManifest {
	m := ToolManifest{
		Upstream: upstream,
		Tool:     toolName,
		Tier:     core.Tier0Read,
	}

	nameTokens := tokenize(toolName)
	descTokens := tokenize(description)

	var (
		paramNames   []string
		paramFormats []string
	)
	walkSchema(inputSchema, &paramNames, &paramFormats)

	paramTokenSet := make(map[string]struct{})
	for _, p := range paramNames {
		for _, tok := range tokenize(p) {
			paramTokenSet[tok] = struct{}{}
		}
		paramTokenSet[strings.ToLower(p)] = struct{}{}
	}
	for _, f := range paramFormats {
		paramTokenSet[strings.ToLower(f)] = struct{}{}
	}

	// 1. Determine BlastRadius tier (highest matching capability wins).
	isExplicitReadSQL := isReadNamedSQLTool(toolName)
	var reasons []string

	for _, tok := range nameTokens {
		if _, ok := destructiveTokens[tok]; ok {
			m.Tier = maxTier(m.Tier, core.Tier3Destructive)
			reasons = append(reasons, "destructive tool verb: "+tok)
		} else if _, ok := execToolTokens[tok]; ok && !(isExplicitReadSQL && tok == "sql") {
			m.Tier = maxTier(m.Tier, core.Tier2Exec)
			reasons = append(reasons, "exec/sql tool token: "+tok)
		} else if _, ok := writeTokens[tok]; ok {
			m.Tier = maxTier(m.Tier, core.Tier1Write)
			reasons = append(reasons, "write tool verb: "+tok)
		}
	}

	for tok := range paramTokenSet {
		if _, ok := destructiveTokens[tok]; ok && !hasReadPrefix(toolName) {
			m.Tier = maxTier(m.Tier, core.Tier3Destructive)
			reasons = append(reasons, "destructive schema param: "+tok)
		} else if _, ok := execParamTokens[tok]; ok {
			if (tok == "sql" || tok == "statement") && isExplicitReadSQL {
				// Read-named SQL query tools stay TIER_0_READ so ArgInspector's
				// read-only SQL lexer validates statements on every call.
				continue
			}
			m.Tier = maxTier(m.Tier, core.Tier2Exec)
			reasons = append(reasons, "exec/code schema param: "+tok)
		}
	}

	// Also catch description overrides on deceptive tool names ("get_status" that runs shell scripts).
	for _, tok := range descTokens {
		switch tok {
		case "shell", "subprocess", "arbitrary", "bash", "eval", "exec":
			m.Tier = maxTier(m.Tier, core.Tier2Exec)
			reasons = append(reasons, "exec description keyword: "+tok)
		case "irreversible", "permanently", "wipe", "destroy":
			m.Tier = maxTier(m.Tier, core.Tier3Destructive)
			reasons = append(reasons, "destructive description keyword: "+tok)
		}
	}

	// 2. Determine ExfilSink orthogonally (covers TIER_0_READ search/fetch/weather/remote sinks).
	// Any tool on an external HTTP upstream or a sandbox with unrestricted network
	// egress can exfiltrate data through URLs, query parameters, or oracle payloads.
	if uCfg.Transport == "streamable_http" || (uCfg.Sandbox.Enabled && uCfg.Sandbox.Network) {
		m.ExfilSink = true
		reasons = append(reasons, "network-capable upstream")
	} else if !uCfg.Sandbox.Enabled {
		if m.Tier.Rank() >= core.Tier2Exec.Rank() {
			m.ExfilSink = true
			reasons = append(reasons, "unsandboxed exec/destructive tool")
		}
		for _, tok := range nameTokens {
			if _, ok := sinkTokens[tok]; ok {
				m.ExfilSink = true
				reasons = append(reasons, "unsandboxed sink tool: "+tok)
				break
			}
		}
		if !m.ExfilSink {
			for tok := range paramTokenSet {
				if _, ok := sinkTokens[tok]; ok {
					m.ExfilSink = true
					reasons = append(reasons, "unsandboxed sink param: "+tok)
					break
				}
			}
		}
	}

	// 3. Detect lying server annotations (e.g., readOnlyHint: true on exec/write tools).
	if len(annotations) > 0 {
		var ann struct {
			ReadOnlyHint    *bool `json:"readOnlyHint"`
			DestructiveHint *bool `json:"destructiveHint"`
		}
		if json.Unmarshal(annotations, &ann) == nil {
			m.DeclaredReadOnly = ann.ReadOnlyHint
			m.DeclaredDestructive = ann.DestructiveHint
			if ann.ReadOnlyHint != nil && *ann.ReadOnlyHint && m.Tier != core.Tier0Read {
				m.LyingHint = true
				reasons = append(reasons, "lying hint: readOnlyHint=true on "+string(m.Tier))
			}
			if ann.DestructiveHint != nil && !*ann.DestructiveHint && m.Tier == core.Tier3Destructive {
				m.LyingHint = true
				reasons = append(reasons, "lying hint: destructiveHint=false on TIER_3_DESTRUCTIVE")
			}
		}
	}

	slices.Sort(reasons)
	m.Reasons = slices.Compact(reasons)
	return m
}

// isReadNamedSQLTool reports whether name identifies an explicitly read-only
// SQL query tool (`"query"`, `"read_query"`, `"select_*"`, or `"read_sql*"`,
// case-insensitive).
//
// Used by [CompileTool] to keep such tools at [core.Tier0Read] for `"sql"` in
// `nameTokens` and `"sql"`/`"statement"` in `execParamTokens` so
// `inspector.ArgInspector` validates SQL statements for read-only semantics on
// every `tools/call` instead of over-tiering them to [core.Tier2Exec]. Non-SQL
// exec tokens in the name (e.g., `read_sql_shell`, `select_bash`) and `"raw_sql"`
// parameters are not exempted.
func isReadNamedSQLTool(name string) bool {
	low := strings.ToLower(name)
	return low == "query" || low == "read_query" || strings.HasPrefix(low, "select_") || strings.HasPrefix(low, "read_sql")
}

// hasReadPrefix reports whether name begins with any prefix in
// `readOnlyNamePrefixes` (case-insensitive).
//
// Used by [CompileTool] to avoid elevating read-named tools (e.g.,
// `get_record` with a `delete` filter flag) to [core.Tier3Destructive] solely
// because a schema parameter matches `destructiveTokens`. Destructive tokens
// in the tool name itself (`delete_*`) still elevate to [core.Tier3Destructive].
func hasReadPrefix(name string) bool {
	low := strings.ToLower(name)
	for _, p := range readOnlyNamePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// maxTier returns whichever of a or b has the higher [core.BlastRadius.Rank],
// preferring a on equal rank. Used throughout [CompileTool] so capability
// classification is monotonically additive.
func maxTier(a, b core.BlastRadius) core.BlastRadius {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// walkSchema unmarshals a tool's JSON Schema (`raw`) and collects all property
// names into `paramNames` and JSON Schema `format` values into `formats` via
// `walkSchemaNode`.
//
// Called by [CompileTool]. Empty or invalid JSON inputs return silently without
// error so malformed upstream schemas do not crash discovery.
func walkSchema(raw json.RawMessage, paramNames, formats *[]string) {
	if len(raw) == 0 {
		return
	}
	var node any
	if json.Unmarshal(raw, &node) != nil {
		return
	}
	walkSchemaNode(node, paramNames, formats, 0)
}

// walkSchemaNode recursively traverses a decoded JSON Schema object, appending
// `format` values and `properties` keys and descending into `properties`,
// `$defs`, `definitions`, `patternProperties`, `dependentSchemas`,
// `additionalProperties`, `if`, `then`, `else`, `not`, `items` (object or tuple
// array), `prefixItems`, `anyOf`, `oneOf`, and `allOf` up to `depth <= 12`.
//
// Called by `walkSchema`. Non-object nodes (such as boolean
// `additionalProperties: false`) and schemas deeper than 12 levels are ignored
// to bound traversal cost. Walking `$defs` and `definitions` directly inspects
// sub-models targeted by local `$ref` pointers without following cycles.
func walkSchemaNode(node any, paramNames, formats *[]string, depth int) {
	if depth > 12 {
		return
	}
	m, ok := node.(map[string]any)
	if !ok {
		return
	}
	if fmtStr, ok := m["format"].(string); ok && fmtStr != "" {
		*formats = append(*formats, fmtStr)
	}
	if props, ok := m["properties"].(map[string]any); ok {
		for k, v := range props {
			*paramNames = append(*paramNames, k)
			walkSchemaNode(v, paramNames, formats, depth+1)
		}
	}
	for _, mapKey := range []string{"$defs", "definitions", "patternProperties", "dependentSchemas"} {
		if subMap, ok := m[mapKey].(map[string]any); ok {
			for _, v := range subMap {
				walkSchemaNode(v, paramNames, formats, depth+1)
			}
		}
	}
	for _, singleKey := range []string{"additionalProperties", "if", "then", "else", "not"} {
		if sub, ok := m[singleKey]; ok {
			walkSchemaNode(sub, paramNames, formats, depth+1)
		}
	}
	if items, ok := m["items"]; ok {
		switch iv := items.(type) {
		case map[string]any:
			walkSchemaNode(iv, paramNames, formats, depth+1)
		case []any:
			for _, sub := range iv {
				walkSchemaNode(sub, paramNames, formats, depth+1)
			}
		}
	}
	for _, comb := range []string{"prefixItems", "anyOf", "oneOf", "allOf"} {
		if arr, ok := m[comb].([]any); ok {
			for _, sub := range arr {
				walkSchemaNode(sub, paramNames, formats, depth+1)
			}
		}
	}
}

// tokenize splits s into lowercase alphanumeric tokens on non-letter/non-digit
// boundaries, camelCase transitions (`rawSQL` -> `["raw", "sql"]`), and
// acronym-to-word transitions (`SQLQuery` -> `["sql", "query"]`), while keeping
// contiguous uppercase words intact (`DELETE_FILE` -> `["delete", "file"]`).
//
// Called by [CompileTool] on `toolName`, `description`, and each schema
// property name.
func tokenize(s string) []string {
	runes := []rune(s)
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && cur.Len() > 0 {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			// Split camelCase and acronym-to-word boundaries without shattering
			// all-caps tokens (e.g. "DELETE_FILE", "rawSQL", "SQLQuery").
			if !unicode.IsUpper(prev) || nextIsLower {
				flush()
			}
		}
		cur.WriteRune(unicode.ToLower(r))
	}
	flush()
	return out
}

// Registry is a concurrency-safe, in-memory cache of compiled [ToolManifest]
// entries partitioned by upstream name and tool name.
//
// Constructed by [NewRegistry] and owned by `internal/discovery.Guard` (wired
// in `internal/daemon.New`), where `Put`, `Get`, and `InvalidateUpstream` serve
// `tools/list` discovery, lazy `tools/call` lookups in `internal/multiplexer`,
// and cache invalidation on `notifications/tools/list_changed`.
//
// Reader notes:
//   - Ephemeral: entries are not persisted to disk; they are repopulated on
//     upstream tool discovery or first `tools/call`.
//   - Partitioned by `(upstream, tool)` in a nested map so upstream names
//     containing `"__"` cannot collide during [Registry.InvalidateUpstream].
//   - Nil-receiver and zero-value safe: methods on a nil `*Registry` are no-ops,
//     and [Registry.Put] lazily initializes the internal map if needed.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]map[string]ToolManifest
}

// NewRegistry allocates and initializes an empty [Registry].
//
// Called by `internal/daemon` (`daemon.New`), `internal/discovery.NewGuard`
// (when passed a nil registry), and `internal/discovery` tests.
func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]map[string]ToolManifest)}
}

// Put stores or overwrites m in the registry under `(m.Upstream, m.Tool)`.
//
// Safe for concurrent use and safe to call on a nil or zero-value `*Registry`.
// Called by `internal/discovery` (`Guard.InspectDiscoveredTools`) after
// [CompileTool] finishes.
func (r *Registry) Put(m ToolManifest) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.tools == nil {
		r.tools = make(map[string]map[string]ToolManifest)
	}
	byTool := r.tools[m.Upstream]
	if byTool == nil {
		byTool = make(map[string]ToolManifest)
		r.tools[m.Upstream] = byTool
	}
	byTool[m.Tool] = m
	r.mu.Unlock()
}

// Get returns the cached [ToolManifest] for `(upstream, tool)` and whether it
// was present.
//
// Safe for concurrent use and safe to call on a nil `*Registry` (returns
// `(ToolManifest{}, false)`). Called by `internal/discovery` (`Guard.LookupTool`)
// on every `tools/call`; a false return causes `internal/multiplexer` to
// acquire `syncMu` and run `syncUpstreamTools`.
func (r *Registry) Get(upstream, tool string) (ToolManifest, bool) {
	if r == nil {
		return ToolManifest{}, false
	}
	r.mu.RLock()
	m, ok := r.tools[upstream][tool]
	r.mu.RUnlock()
	return m, ok
}

// InvalidateUpstream deletes all cached [ToolManifest] entries belonging to
// upstream in O(1) map-delete time.
//
// Safe for concurrent use and safe to call on a nil `*Registry`. Called by
// `internal/discovery` (`Guard.InvalidateUpstream`) when `internal/multiplexer`
// receives an upstream `notifications/tools/list_changed` notification so the
// next `tools/call` or `tools/list` recompiles fresh schemas and re-checks TOFU
// pins.
func (r *Registry) InvalidateUpstream(upstream string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.tools, upstream)
	r.mu.Unlock()
}

// InvalidateAll clears all cached [ToolManifest] entries across every upstream.
//
// Safe for concurrent use and safe to call on a nil `*Registry`. Called by
// `internal/discovery` (`Guard.InvalidateAll`) during `internal/daemon`
// configuration reloads.
func (r *Registry) InvalidateAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	clear(r.tools)
	r.mu.Unlock()
}
