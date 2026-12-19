package compiler

import (
	"cmp"
	"slices"
	"strings"
	"sync"
)

// =============================================================================
// Types
// =============================================================================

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
//   - Nil-receiver and zero-value safe: methods on a nil `*Registry` are
//     no-ops, and [Registry.Put] lazily initializes the internal map if needed.
//   - Isolated: [Registry.Put] and [Registry.Get] defensively clone pointer and
//     slice fields via [cloneManifest] so callers cannot mutate cached entries.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]map[string]ToolManifest
}

// =============================================================================
// Construction
// =============================================================================

// NewRegistry allocates and initializes an empty [Registry].
//
// Called by `internal/daemon` (`daemon.New`), `internal/discovery.NewGuard`
// (when passed a nil registry), and `internal/discovery` tests.
func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]map[string]ToolManifest)}
}

// =============================================================================
// Operations
// =============================================================================

// Put stores or overwrites m in the registry under `(m.Upstream, m.Tool)`.
//
// Safe for concurrent use and safe to call on a nil or zero-value `*Registry`.
// Called by `internal/discovery` (`Guard.InspectDiscoveredTools`) after
// [CompileTool] finishes.
func (r *Registry) Put(m ToolManifest) {
	if r == nil {
		return
	}
	cloned := cloneManifest(m)
	r.mu.Lock()
	if r.tools == nil {
		r.tools = make(map[string]map[string]ToolManifest)
	}
	byTool := r.tools[m.Upstream]
	if byTool == nil {
		byTool = make(map[string]ToolManifest)
		r.tools[m.Upstream] = byTool
	}
	byTool[m.Tool] = cloned
	r.mu.Unlock()
}

// Get returns a defensive copy of the cached [ToolManifest] for
// `(upstream, tool)` and whether it was present.
//
// Safe for concurrent use and safe to call on a nil `*Registry` (returns
// `(ToolManifest{}, false)`). Called by `internal/discovery`
// (`Guard.LookupTool`) on every `tools/call`; a false return causes
// `internal/multiplexer` to acquire `syncMu` and run `syncUpstreamTools`.
func (r *Registry) Get(upstream, tool string) (ToolManifest, bool) {
	if r == nil {
		return ToolManifest{}, false
	}
	r.mu.RLock()
	m, ok := r.tools[upstream][tool]
	r.mu.RUnlock()
	if !ok {
		return ToolManifest{}, false
	}
	return cloneManifest(m), true
}

// List returns defensive copies of all cached [ToolManifest] entries sorted
// deterministically by `(Upstream, Tool)`.
//
// Safe for concurrent use and safe to call on a nil `*Registry` (returns nil).
func (r *Registry) List() []ToolManifest {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]ToolManifest, 0)
	for _, byTool := range r.tools {
		for _, m := range byTool {
			out = append(out, cloneManifest(m))
		}
	}
	r.mu.RUnlock()
	slices.SortFunc(out, func(a, b ToolManifest) int {
		return cmp.Or(strings.Compare(a.Upstream, b.Upstream), strings.Compare(a.Tool, b.Tool))
	})
	return out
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

// =============================================================================
// Helpers
// =============================================================================

// cloneManifest returns a shallow copy of m with independent copies of its
// `DeclaredReadOnly`, `DeclaredDestructive`, and `Reasons` fields.
func cloneManifest(m ToolManifest) ToolManifest {
	if m.DeclaredReadOnly != nil {
		v := *m.DeclaredReadOnly
		m.DeclaredReadOnly = &v
	}
	if m.DeclaredDestructive != nil {
		v := *m.DeclaredDestructive
		m.DeclaredDestructive = &v
	}
	if m.Reasons != nil {
		m.Reasons = slices.Clone(m.Reasons)
	}
	return m
}
