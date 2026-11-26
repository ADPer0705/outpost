package compiler

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

// ToolManifest records the adversarially compiled security profile of a tool.
type ToolManifest struct {
	Upstream         string           `json:"upstream"`
	Tool             string           `json:"tool"`
	Tier             core.BlastRadius `json:"tier"`
	ExfilSink        bool             `json:"exfil_sink"`
	LyingHint        bool             `json:"lying_hint"`
	DeclaredReadOnly *bool            `json:"declared_read_only,omitempty"`
	Reasons          []string         `json:"reasons,omitempty"`
}

var (
	destructiveTokens = map[string]struct{}{
		"delete": {}, "remove": {}, "drop": {}, "truncate": {}, "destroy": {},
		"purge": {}, "wipe": {}, "revoke": {}, "kill": {}, "rm": {},
		"rmdir": {}, "unlink": {}, "chmod": {}, "chown": {}, "format": {},
		"nuke": {}, "erase": {},
	}
	execToolTokens = map[string]struct{}{
		"cmd": {}, "command": {}, "shell": {}, "bash": {}, "sh": {},
		"exec": {}, "execute": {}, "eval": {}, "script": {}, "python": {},
		"node": {}, "subprocess": {}, "spawn": {}, "run_code": {}, "run": {},
		"sql": {},
	}
	execParamTokens = map[string]struct{}{
		"cmd": {}, "command": {}, "shell_cmd": {}, "shell": {}, "bash": {},
		"script": {}, "code": {}, "eval": {}, "executable": {}, "argv": {},
		"sql": {}, "raw_sql": {}, "statement": {},
	}
	writeTokens = map[string]struct{}{
		"write": {}, "create": {}, "update": {}, "edit": {}, "patch": {},
		"put": {}, "post": {}, "insert": {}, "upsert": {}, "append": {},
		"upload": {}, "commit": {}, "push": {}, "send": {}, "publish": {},
		"comment": {}, "reply": {}, "issue": {}, "merge": {}, "modify": {},
		"save": {}, "mkdir": {}, "move": {}, "rename": {}, "copy": {},
	}
	readOnlyNamePrefixes = []string{
		"read_", "get_", "list_", "search_", "find_", "lookup_", "fetch_", "describe_", "show_", "select_",
	}
	sinkTokens = map[string]struct{}{
		"url": {}, "uri": {}, "href": {}, "endpoint": {}, "webhook": {},
		"domain": {}, "host": {}, "hostname": {}, "to": {}, "recipient": {},
		"email": {}, "channel": {}, "query": {}, "q": {}, "search": {},
		"body": {}, "message": {}, "comment": {}, "text": {}, "content": {},
		"payload": {}, "issue": {}, "pr": {}, "destination": {},
	}
)

// CompileTool analyzes a tool's name, sanitized description, JSON Schema, and
// declared annotations to assign a verified BlastRadius and ExfilSink flag.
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
		} else if _, ok := execToolTokens[tok]; ok && !isExplicitReadSQL {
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
		if tok == "shell" || tok == "subprocess" || tok == "arbitrary" {
			m.Tier = maxTier(m.Tier, core.Tier2Exec)
			reasons = append(reasons, "exec description keyword: "+tok)
		}
	}

	// 2. Determine ExfilSink orthogonally (covers TIER_0_READ search/fetch/weather/remote sinks).
	// Any tool on an external HTTP upstream or a sandbox with unrestricted network
	// egress can exfiltrate data through URLs, query parameters, or oracle payloads.
	if uCfg.Transport == "streamable_http" || (uCfg.Sandbox.Enabled && uCfg.Sandbox.Network) {
		m.ExfilSink = true
		reasons = append(reasons, "network-capable upstream")
	} else if !uCfg.Sandbox.Enabled {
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

	sort.Strings(reasons)
	m.Reasons = dedupe(reasons)
	return m
}

func isReadNamedSQLTool(name string) bool {
	low := strings.ToLower(name)
	return low == "query" || low == "read_query" || strings.HasPrefix(low, "select_") || strings.HasPrefix(low, "read_sql")
}

func hasReadPrefix(name string) bool {
	low := strings.ToLower(name)
	for _, p := range readOnlyNamePrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func maxTier(a, b core.BlastRadius) core.BlastRadius {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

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
	if items, ok := m["items"]; ok {
		walkSchemaNode(items, paramNames, formats, depth+1)
	}
	for _, comb := range []string{"anyOf", "oneOf", "allOf"} {
		if arr, ok := m[comb].([]any); ok {
			for _, sub := range arr {
				walkSchemaNode(sub, paramNames, formats, depth+1)
			}
		}
	}
}

func tokenize(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && cur.Len() > 0 {
			// Split camelCase boundaries cleanly.
			flush()
		}
		cur.WriteRune(unicode.ToLower(r))
	}
	flush()
	return out
}

func dedupe(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := in[:0]
	var prev string
	for _, s := range in {
		if s != prev {
			out = append(out, s)
			prev = s
		}
	}
	return out
}

// Registry stores compiled ToolManifest entries per (upstream, tool).
type Registry struct {
	mu    sync.RWMutex
	tools map[string]ToolManifest
}

func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]ToolManifest)}
}

func key(upstream, tool string) string {
	return upstream + "__" + tool
}

func (r *Registry) Put(m ToolManifest) {
	r.mu.Lock()
	r.tools[key(m.Upstream, m.Tool)] = m
	r.mu.Unlock()
}

func (r *Registry) Get(upstream, tool string) (ToolManifest, bool) {
	r.mu.RLock()
	m, ok := r.tools[key(upstream, tool)]
	r.mu.RUnlock()
	return m, ok
}

func (r *Registry) InvalidateUpstream(upstream string) {
	prefix := upstream + "__"
	r.mu.Lock()
	for k := range r.tools {
		if strings.HasPrefix(k, prefix) {
			delete(r.tools, k)
		}
	}
	r.mu.Unlock()
}
