package gateway

import (
	"io"
	"log/slog"
	"testing"

	"github.com/ADPer0705/outpost/internal/router"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestReconcileAddsChangesAndRemoves(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	registered := map[string]string{}
	var added, removed []string
	add := func(name string, _ *mcp.Tool) bool { added = append(added, name); return true }
	remove := func(name string) { removed = append(removed, name) }

	desired := map[string]*mcp.Tool{
		"a": {Name: "a", Description: "first", InputSchema: map[string]any{"type": "object"}},
	}
	reconcile(registered, desired, "tool", log, remove, add)
	if len(added) != 1 || added[0] != "a" || len(removed) != 0 {
		t.Fatalf("first reconcile: added=%v removed=%v", added, removed)
	}
	if _, ok := registered["a"]; !ok {
		t.Fatal("tool was not recorded as registered")
	}

	added, removed = nil, nil
	reconcile(registered, desired, "tool", log, remove, add)
	if len(added) != 0 || len(removed) != 0 {
		t.Fatalf("unchanged reconcile: added=%v removed=%v", added, removed)
	}

	added, removed = nil, nil
	desired["a"] = &mcp.Tool{Name: "a", Description: "changed", InputSchema: map[string]any{"type": "object"}}
	reconcile(registered, desired, "tool", log, remove, add)
	if len(added) != 1 || added[0] != "a" || len(removed) != 0 {
		t.Fatalf("changed reconcile: added=%v removed=%v", added, removed)
	}

	added, removed = nil, nil
	delete(desired, "a")
	reconcile(registered, desired, "tool", log, remove, add)
	if len(added) != 0 || len(removed) != 1 || removed[0] != "a" {
		t.Fatalf("removal reconcile: added=%v removed=%v", added, removed)
	}
	if _, ok := registered["a"]; ok {
		t.Fatal("tool remained registered after removal")
	}
}

func TestReconcileDoesNotRecordFailedAdd(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	registered := map[string]string{}
	desired := map[string]*mcp.Tool{
		"bad": {Name: "bad", InputSchema: map[string]any{"type": "object"}},
	}
	reconcile(registered, desired, "tool", log,
		func(string) {},
		func(string, *mcp.Tool) bool { return false })
	if _, ok := registered["bad"]; ok {
		t.Fatal("failed add was recorded as registered")
	}
}

func TestRewriteResultResourceURIs(t *testing.T) {
	g := &Gateway{router: router.New("__")}
	tool := &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.ResourceLink{URI: "file:///a"},
		&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "file:///b"}},
	}}
	g.rewriteCallToolResult("fs", tool)
	if got := tool.Content[0].(*mcp.ResourceLink).URI; got != "outpost://fs/file:///a" {
		t.Fatalf("resource link URI = %q", got)
	}
	if got := tool.Content[1].(*mcp.EmbeddedResource).Resource.URI; got != "outpost://fs/file:///b" {
		t.Fatalf("embedded resource URI = %q", got)
	}

	prompt := &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{
		Content: &mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "file:///c"}},
	}}}
	g.rewritePromptResult("fs", prompt)
	if got := prompt.Messages[0].Content.(*mcp.EmbeddedResource).Resource.URI; got != "outpost://fs/file:///c" {
		t.Fatalf("prompt resource URI = %q", got)
	}

	read := &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "file:///d"}}}
	g.rewriteReadResourceResult("fs", read)
	if got := read.Contents[0].URI; got != "outpost://fs/file:///d" {
		t.Fatalf("read resource URI = %q", got)
	}
}

func TestValidToolSchema(t *testing.T) {
	if !validToolSchema(map[string]any{"type": "object"}) {
		t.Fatal("object schema rejected")
	}
	if validToolSchema(map[string]any{"type": "string"}) {
		t.Fatal("non-object schema accepted")
	}
	if validToolSchema(make(chan int)) {
		t.Fatal("unmarshalable schema accepted")
	}
}

func TestExposedFeaturesOnlyReportsRegistered(t *testing.T) {
	g := &Gateway{
		router:              router.New("__"),
		registeredTools:     map[string]string{"s__ok": "x"},
		registeredPrompts:   map[string]string{},
		registeredResources: map[string]string{},
		registeredTemplates: map[string]string{},
	}
	snap := upstream.Snapshot{
		Name:   "s",
		Status: upstream.StatusReady,
		Tools:  []*mcp.Tool{{Name: "ok"}, nil, {Name: "skipped"}},
	}
	tools, _, _, _ := g.exposedFeatures(snap)
	if len(tools) != 1 || tools[0] != "s__ok" {
		t.Fatalf("tools = %v", tools)
	}
	snap.Status = upstream.StatusDegraded
	if tools, _, _, _ := g.exposedFeatures(snap); len(tools) != 0 {
		t.Fatalf("degraded server exposed tools: %v", tools)
	}
}
