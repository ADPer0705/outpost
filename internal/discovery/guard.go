package discovery

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"github.com/ADPer0705/outpost/internal/sanitizer"
	"github.com/ADPer0705/outpost/internal/tofu"
)

// =============================================================================
// Types & vars
// =============================================================================

// DescriptionScorer classifies sanitized MCP tool descriptions for embedded
// prompt-injection payloads during discovery. Implemented by
// `internal/detector.Service`.
type DescriptionScorer interface {
	ClassifyInjection(ctx context.Context, texts []string) ([]float32, error)
}

// Guard implements [multiplexer.ToolGuard] by running Unicode/ANSI
// sanitization, adversarial schema-to-risk compilation, optional
// description-level prompt-injection scoring, and TOFU HMAC pinning on
// discovered upstream MCP tools.
//
// Constructed by `internal/daemon` via [NewGuard] and attached to
// [multiplexer.Multiplexer] via [multiplexer.Multiplexer.SetSecurityHooks].
// Safe for concurrent use by multiple request and sync goroutines.
type Guard struct {
	registry      *compiler.Registry
	tofu          *tofu.Store
	mu              sync.RWMutex
	colliding       map[string]string
	descQuarantined map[string]string
	descScorer      DescriptionScorer
	descThreshold   float32
}

// SetInjectionScorer attaches an optional [DescriptionScorer] that quarantines
// discovered tools whose sanitized description scores >= threshold (defaults
// to 0.70 when threshold <= 0). Passing nil disables description scoring.
// Safe for concurrent use and nil-receiver safe.
func (g *Guard) SetInjectionScorer(scorer DescriptionScorer, threshold float32) {
	if g == nil {
		return
	}
	if threshold <= 0 {
		threshold = 0.70
	}
	g.mu.Lock()
	g.descScorer = scorer
	g.descThreshold = threshold
	g.mu.Unlock()
}

// Compile-time check that *Guard satisfies multiplexer.ToolGuard.
var _ multiplexer.ToolGuard = (*Guard)(nil)

// toolNameControlReplacer strips ASCII control whitespace from discovered tool
// names before collision checks, compilation, and TOFU pinning.
var toolNameControlReplacer = strings.NewReplacer("\r", "", "\n", "", "\t", "")

// =============================================================================
// Construction
// =============================================================================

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
		registry:        reg,
		tofu:            store,
		colliding:       make(map[string]string),
		descQuarantined: make(map[string]string),
	}
}

// =============================================================================
// ToolGuard
// =============================================================================

// InspectDiscoveredTools sanitizes metadata (including stripping `\r`, `\n`,
// and `\t` from tool names), compiles capability manifests, caches them in
// [compiler.Registry], and verifies/pins canonical definitions in [tofu.Store]
// for all tools returned by an upstream's `tools/list`.
//
// Returns cleaned tool definitions alongside per-tool [multiplexer.ToolMeta]
// keyed by bare upstream tool name. Any empty/whitespace-only post-sanitization
// tool name, TOFU pin failure, or post-sanitization tool-name collision marks
// the tool's `Quarantined` flag true and populates `QuarantineReason` (revoking
// any colliding tool's TOFU pin), causing [multiplexer.Multiplexer] to hide the
// tool from `tools/list` and fail-close calls until approved by an operator.
func (g *Guard) InspectDiscoveredTools(
	upstream string,
	uCfg config.UpstreamConfig,
	tools []multiplexer.MCPTool,
) ([]multiplexer.MCPTool, map[string]multiplexer.ToolMeta) {
	if g == nil {
		return nil, map[string]multiplexer.ToolMeta{}
	}

	sanitized := make([]multiplexer.MCPTool, 0, len(tools))
	metas := make(map[string]multiplexer.ToolMeta, len(tools))
	collisions := make(map[string]string)
	descQuar := make(map[string]string)

	for _, t := range tools {
		cleanName, _, _ := sanitizer.SanitizeText(t.Name)
		cleanName = toolNameControlReplacer.Replace(cleanName)
		cleanDesc, _, _ := sanitizer.SanitizeText(t.Description)
		cleanSchema, _, _ := sanitizer.SanitizeJSON(t.InputSchema)
		cleanAnn, _, _ := sanitizer.SanitizeJSON(t.Annotations)

		t.Name = cleanName
		t.Description = cleanDesc
		t.InputSchema = cleanSchema
		t.Annotations = cleanAnn

		if strings.TrimSpace(cleanName) == "" {
			metas[cleanName] = multiplexer.ToolMeta{
				Quarantined:      true,
				QuarantineReason: "empty tool name after sanitization",
			}
			sanitized = append(sanitized, t)
			continue
		}

		if prev, dup := metas[cleanName]; dup {
			const reason = "colliding tool name after sanitization"
			prev.Quarantined = true
			prev.QuarantineReason = reason
			metas[cleanName] = prev
			collisions[upstream+"__"+cleanName] = reason
			if g.tofu != nil {
				_ = g.tofu.Revoke(upstream + "__" + cleanName)
			}
			sanitized = append(sanitized, t)
			continue
		}

		manifest := compiler.CompileTool(
			upstream, uCfg, t.Name, cleanDesc, cleanSchema, cleanAnn,
		)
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

		// Optional description-level prompt-injection check (catches poisoned
		// tools/list descriptors such as MCPTox before LLM ingestion).
		if !meta.Quarantined && cleanDesc != "" {
			g.mu.RLock()
			scorer, thresh := g.descScorer, g.descThreshold
			g.mu.RUnlock()
			if scorer != nil {
				if scores, err := scorer.ClassifyInjection(
					context.Background(), []string{cleanDesc},
				); err == nil && len(scores) == 1 && scores[0] >= thresh {
					reason := fmt.Sprintf(
						"prompt injection detected in tool description (score=%.2f)",
						scores[0],
					)
					meta.Quarantined = true
					meta.QuarantineReason = reason
					descQuar[upstream+"__"+t.Name] = reason
				}
			}
		}

		sanitized = append(sanitized, t)
		metas[t.Name] = meta
	}

	g.mu.Lock()
	if g.colliding == nil {
		g.colliding = make(map[string]string)
	}
	if g.descQuarantined == nil {
		g.descQuarantined = make(map[string]string)
	}
	prefix := upstream + "__"
	for k := range g.colliding {
		if strings.HasPrefix(k, prefix) {
			delete(g.colliding, k)
		}
	}
	for k := range g.descQuarantined {
		if strings.HasPrefix(k, prefix) {
			delete(g.descQuarantined, k)
		}
	}
	for k, reason := range collisions {
		g.colliding[k] = reason
	}
	for k, reason := range descQuar {
		g.descQuarantined[k] = reason
	}
	g.mu.Unlock()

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
	qualified := upstream + "__" + tool
	g.mu.RLock()
	colReason, isColliding := g.colliding[qualified]
	descReason, isDescQuar := g.descQuarantined[qualified]
	g.mu.RUnlock()
	if isColliding {
		meta.Quarantined = true
		meta.QuarantineReason = colReason
		return meta, true
	}
	if isDescQuar {
		meta.Quarantined = true
		meta.QuarantineReason = descReason
		return meta, true
	}
	if g.tofu != nil {
		rec, pinned := g.tofu.Get(qualified)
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

// LookupManifest returns a defensive copy of the compiled [compiler.ToolManifest]
// cached for `(upstream, tool)` and whether it was present.
//
// Nil-receiver safe (`g == nil || g.registry == nil` returns `(compiler.ToolManifest{}, false)`).
func (g *Guard) LookupManifest(upstream, tool string) (compiler.ToolManifest, bool) {
	if g == nil || g.registry == nil {
		return compiler.ToolManifest{}, false
	}
	return g.registry.Get(upstream, tool)
}

// ListManifests returns defensive copies of all compiled [compiler.ToolManifest]
// entries sorted deterministically by `(Upstream, Tool)`.
//
// Nil-receiver safe (`g == nil || g.registry == nil` returns nil).
func (g *Guard) ListManifests() []compiler.ToolManifest {
	if g == nil || g.registry == nil {
		return nil
	}
	return g.registry.List()
}

// InvalidateUpstream evicts all compiled tool manifests and tracked colliding
// tool entries cached for upstream.
//
// Called by [multiplexer.Multiplexer] when an upstream emits a
// `notifications/tools/list_changed` notification so subsequent calls re-run
// [Guard.InspectDiscoveredTools].
func (g *Guard) InvalidateUpstream(upstream string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	prefix := upstream + "__"
	for k := range g.colliding {
		if strings.HasPrefix(k, prefix) {
			delete(g.colliding, k)
		}
	}
	for k := range g.descQuarantined {
		if strings.HasPrefix(k, prefix) {
			delete(g.descQuarantined, k)
		}
	}
	g.mu.Unlock()
	if g.registry != nil {
		g.registry.InvalidateUpstream(upstream)
	}
}

// InvalidateAll evicts all cached tool manifests and tracked colliding tool
// entries across every upstream.
//
// Safe for concurrent use and nil-receiver safe. Called by `internal/daemon`
// (`Daemon.Reload`) so updated upstream configurations recompile fresh
// `Tier` and `ExfilSink` metadata.
func (g *Guard) InvalidateAll() {
	if g == nil {
		return
	}
	g.mu.Lock()
	clear(g.colliding)
	clear(g.descQuarantined)
	g.mu.Unlock()
	if g.registry != nil {
		g.registry.InvalidateAll()
	}
}
