package discovery

import (
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"github.com/ADPer0705/outpost/internal/sanitizer"
	"github.com/ADPer0705/outpost/internal/tofu"
)

// Guard implements multiplexer.ToolGuard by running Unicode/ANSI sanitization,
// adversarial schema-to-risk compilation, and TOFU HMAC pinning on discovered tools.
type Guard struct {
	registry *compiler.Registry
	tofu     *tofu.Store
}

func NewGuard(reg *compiler.Registry, store *tofu.Store) *Guard {
	if reg == nil {
		reg = compiler.NewRegistry()
	}
	return &Guard{
		registry: reg,
		tofu:     store,
	}
}

func (g *Guard) InspectDiscoveredTools(upstream string, uCfg config.UpstreamConfig, tools []multiplexer.MCPTool) ([]multiplexer.MCPTool, map[string]multiplexer.ToolMeta) {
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
		g.registry.Put(manifest)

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

func (g *Guard) LookupTool(upstream, tool string) (multiplexer.ToolMeta, bool) {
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
		if rec, ok := g.tofu.Get(upstream + "__" + tool); ok && rec.Status == tofu.StatusQuarantined {
			meta.Quarantined = true
			meta.QuarantineReason = rec.QuarantineReason
		}
	}
	return meta, true
}

func (g *Guard) InvalidateUpstream(upstream string) {
	g.registry.InvalidateUpstream(upstream)
}
