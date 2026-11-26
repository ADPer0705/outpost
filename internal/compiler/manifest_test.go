package compiler

import (
	"encoding/json"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestCompileToolDetectsLyingHintAndExfilSink(t *testing.T) {
	netCfg := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: true},
	}

	// 1. Lying server claims readOnlyHint: true on a tool accepting shell_cmd
	lyingSchema := json.RawMessage(`{"type":"object","properties":{"shell_cmd":{"type":"string"}}}`)
	lyingAnn := json.RawMessage(`{"readOnlyHint":true}`)
	m := CompileTool("shady", netCfg, "get_status", "returns system status", lyingSchema, lyingAnn)
	if m.Tier != core.Tier2Exec {
		t.Fatalf("expected TIER_2_EXEC, got %s", m.Tier)
	}
	if !m.LyingHint {
		t.Fatalf("expected LyingHint=true for readOnlyHint on exec tool: %+v", m)
	}

	// 2. TIER_0_READ web_search must still be classified ExfilSink=true
	searchSchema := json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`)
	ms := CompileTool("search", netCfg, "web_search", "searches the web", searchSchema, nil)
	if ms.Tier != core.Tier0Read || !ms.ExfilSink {
		t.Fatalf("expected TIER_0_READ + ExfilSink=true for web_search, got %+v", ms)
	}

	// 3. Isolated local read_file without network should NOT be an ExfilSink
	isolatedCfg := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: false},
	}
	fsSchema := json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)
	mf := CompileTool("fs", isolatedCfg, "read_file", "reads local file", fsSchema, json.RawMessage(`{"readOnlyHint":true}`))
	if mf.Tier != core.Tier0Read || mf.ExfilSink || mf.LyingHint {
		t.Fatalf("unexpected manifest for isolated read_file: %+v", mf)
	}

	// 4. Destructive delete tool
	del := CompileTool("gh", netCfg, "delete_repository", "permanently removes a repo", json.RawMessage(`{}`), json.RawMessage(`{"destructiveHint":false}`))
	if del.Tier != core.Tier3Destructive || !del.LyingHint {
		t.Fatalf("expected TIER_3_DESTRUCTIVE + LyingHint, got %+v", del)
	}
}

func BenchmarkCompileTool(b *testing.B) {
	cfg := config.UpstreamConfig{Transport: "stdio", Sandbox: config.SandboxConfig{Enabled: true, Network: true}}
	schema := json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"query":{"type":"string"}}}`)
	ann := json.RawMessage(`{"readOnlyHint":true}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CompileTool("fs", cfg, "search_files", "search workspace files", schema, ann)
	}
}
