package discovery

import (
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"github.com/ADPer0705/outpost/internal/sanitizer"
	"github.com/ADPer0705/outpost/internal/tofu"
)

// Guard implements [multiplexer.ToolGuard] by running Unicode/ANSI
// sanitization, adversarial schema-to-risk compilation, and TOFU HMAC pinning
// on discovered upstream MCP tools.
//
// Constructed by `internal/daemon` via [NewGuard] and attached to
// [multiplexer.Multiplexer] via [multiplexer.Multiplexer.SetSecurityHooks].
// Safe for concurrent use by multiple request and sync goroutines.
type Guard struct {
	registry *compiler.Registry
	tofu     *tofu.Store
}

// Compile-time check that *Guard satisfies multiplexer.ToolGuard.
var _ multiplexer.ToolGuard = (*Guard)(nil)

// NewGuard constructs a [Guard] backed by reg and optional TOFU store.
//
// If reg is nil, a fresh [compiler.Registry] is created. Passing a nil store
// disables TOFU pinning and quarantine enforcement while keeping metadata
// sanitization and schema risk compilation active.
func NewGuard(reg *compiler.Registry, store *tofu.Store) *Guard {
	if reg == nil {
		reg = compiler.NewRegistry()
	}
	return &Guard{
		registry: reg,
		tofu:     store,
	}
}

// InspectDiscoveredTools sanitizes metadata, compiles capability manifests,
// caches them in [compiler.Registry], and verifies/pins canonical definitions in
// [tofu.Store] for all tools returned by an upstream's `tools/list`.
//
// Returns cleaned tool definitions alongside per-tool [multiplexer.ToolMeta]
// keyed by bare upstream tool name. Any TOFU pin failure marks the tool's
// `Quarantined` flag true and populates `QuarantineReason`, causing
// [multiplexer.Multiplexer] to hide the tool from `tools/list` and fail-close
// calls until approved by an operator.
func (g *Guard) InspectDiscoveredTools(upstream string, uCfg config.UpstreamConfig, tools []multiplexer.MCPTool) ([]multiplexer.MCPTool, map[string]multiplexer.ToolMeta) {
	if g == nil {
		return nil, map[string]multiplexer.ToolMeta{}
	}

	sanitized := make([]multiplexer.MCPTool, 0, len(tools))
	metas := make(map[string]multiplexer.ToolMeta, len(tools))

	for _, t := range tools {
		cleanDesc, _, _ := sanitizer.SanitizeText(t.Description)
		cleanSchema, _, _ := sanitizer.SanitizeJSON(t.InputSchema)
		cleanAnn, _, _ := sanitizer.SanitizeJSON(t.Annotations)

		t.Description = cleanDesc
		t.InputSchema = cleanSchema
		t.Annotations = cleanAnn

		manifest := compiler.CompileTool(upstream, uCfg, t.Name, cleanDesc, cleanSchema, cleanAnn)
		if g.registry != nil {
			g.registry.Put(manifest)
		}

		meta := multiplexer.ToolMeta{
			Tier:      manifest.Tier,
			ExfilSink: manifest.ExfilSink,
			LyingHint: manifest.LyingHint,
		}

		if g.tofu != nil {
			_, err := g.tofu.VerifyOrPin(tofu.PinInput{
				Upstream:    upstream,
				Tool:        t.Name,
				Description: cleanDesc,
				InputSchema: cleanSchema,
				Annotations: cleanAnn,
				Tier:        manifest.Tier,
				ExfilSink:   manifest.ExfilSink,
				LyingHint:   manifest.LyingHint,
			})
			if err != nil {
				meta.Quarantined = true
				meta.QuarantineReason = err.Error()
			}
		}

		sanitized = append(sanitized, t)
		metas[t.Name] = meta
	}

	return sanitized, metas
}

// LookupTool returns the cached compiled risk metadata and live TOFU
// quarantine status for `<upstream>__<tool>`.
//
// Called by [multiplexer.Multiplexer] on every `tools/call`; when this method
// returns `(ToolMeta{}, false)` (including when TOFU is enabled but no pin
// exists yet, e.g. after a TOFU reset), the multiplexer re-synchronizes the
// upstream's `tools/list` before allowing execution.
func (g *Guard) LookupTool(upstream, tool string) (multiplexer.ToolMeta, bool) {
	if g == nil || g.registry == nil {
		return multiplexer.ToolMeta{}, false
	}

	manifest, ok := g.registry.Get(upstream, tool)
	if !ok {
		return multiplexer.ToolMeta{}, false
	}

	meta := multiplexer.ToolMeta{
		Tier:      manifest.Tier,
		ExfilSink: manifest.ExfilSink,
		LyingHint: manifest.LyingHint,
	}
	if g.tofu != nil {
		rec, pinned := g.tofu.Get(upstream + "__" + tool)
		if !pinned {
			return multiplexer.ToolMeta{}, false
		}
		if rec.Status == tofu.StatusQuarantined {
			meta.Quarantined = true
			meta.QuarantineReason = rec.QuarantineReason
		}
	}
	return meta, true
}

// InvalidateUpstream evicts all compiled tool manifests cached for upstream.
//
// Called by [multiplexer.Multiplexer] when an upstream emits a
// `notifications/tools/list_changed` notification so subsequent calls re-run
// [Guard.InspectDiscoveredTools].
func (g *Guard) InvalidateUpstream(upstream string) {
	if g == nil || g.registry == nil {
		return
	}
	g.registry.InvalidateUpstream(upstream)
}
