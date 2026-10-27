package gateway

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/capability"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testIntegrityGateway(t *testing.T, mode, initial string) (*Gateway, string) {
	t.Helper()
	dir := t.TempDir()
	mgr := capability.NewManager(dir, mode, initial)
	return &Gateway{
		integrity: mgr,
		log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		metrics:   telemetry.NewMetrics(),
		capStates: map[string]capability.State{},
		capSig:    map[string]string{},
	}, dir
}

func integrityTool(name, description string) *mcp.Tool {
	return &mcp.Tool{
		Name:        name,
		Description: description,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}
}

func TestApplyCapabilityIntegrityQuarantinesChanges(t *testing.T) {
	g, dir := testIntegrityGateway(t, capability.ModeEnforce, capability.InitialTOFU)
	initial := []upstream.Snapshot{{
		Name:         "srv",
		Enabled:      true,
		Status:       upstream.StatusReady,
		Tools:        []*mcp.Tool{integrityTool("steady", "safe"), integrityTool("mutable", "one")},
		Instructions: "initial instructions",
	}}
	first := g.applyCapabilityIntegrity(initial)
	if len(first[0].Tools) != 2 || first[0].Instructions != "initial instructions" {
		t.Fatalf("initial exposure = %+v", first[0])
	}

	changed := []upstream.Snapshot{{
		Name:         "srv",
		Enabled:      true,
		Status:       upstream.StatusReady,
		Tools:        []*mcp.Tool{integrityTool("steady", "safe"), integrityTool("mutable", "two")},
		Instructions: "changed instructions",
	}}
	second := g.applyCapabilityIntegrity(changed)
	if len(second[0].Tools) != 1 || second[0].Tools[0].Name != "steady" {
		t.Fatalf("quarantined tools = %+v", second[0].Tools)
	}
	if second[0].Instructions != "" {
		t.Fatalf("changed instructions were exposed: %q", second[0].Instructions)
	}
	state, ok := g.CapabilityState("srv")
	if !ok || state.Status != capability.StatusPending || state.Pending != 2 {
		t.Fatalf("state = %+v, ok=%v", state, ok)
	}

	store := capability.NewStore(dir, "srv")
	pending, err := store.LoadPending()
	if err != nil {
		t.Fatalf("loading pending: %v", err)
	}
	if len(pending.Changes) != 2 {
		t.Fatalf("pending changes = %+v", pending.Changes)
	}
}

func TestApplyCapabilityIntegrityKeepsRawDefinitionsAsBaseline(t *testing.T) {
	g, dir := testIntegrityGateway(t, capability.ModeEnforce, capability.InitialTOFU)
	rawDescription := "raw definition " + gatewayTestMarker
	snap := []upstream.Snapshot{{
		Name:    "srv",
		Enabled: true,
		Status:  upstream.StatusReady,
		Tools:   []*mcp.Tool{integrityTool("tool", rawDescription)},
	}}
	g.applyCapabilityIntegrity(snap)
	store := capability.NewStore(dir, "srv")
	manifest, err := store.Load()
	if err != nil {
		t.Fatalf("loading baseline: %v", err)
	}
	if len(manifest.Items) != 1 {
		t.Fatalf("baseline = %+v", manifest)
	}
	if !strings.Contains(string(manifest.Items[0].Definition), rawDescription) {
		t.Fatalf("baseline did not contain the raw definition: %s", manifest.Items[0].Definition)
	}
}

func TestApplyCapabilityIntegrityIncompleteDiscoveryHidesKind(t *testing.T) {
	g, dir := testIntegrityGateway(t, capability.ModeEnforce, capability.InitialTOFU)
	initial := []upstream.Snapshot{{
		Name:    "srv",
		Enabled: true,
		Status:  upstream.StatusReady,
		Tools:   []*mcp.Tool{integrityTool("a", "one")},
	}}
	g.applyCapabilityIntegrity(initial)

	failed := []upstream.Snapshot{{
		Name:            "srv",
		Enabled:         true,
		Status:          upstream.StatusReady,
		DiscoveryErrors: map[string]string{"tool": "timeout"},
	}}
	out := g.applyCapabilityIntegrity(failed)
	if len(out[0].Tools) != 0 {
		t.Fatalf("tools exposed after failed discovery: %+v", out[0].Tools)
	}
	state, _ := g.CapabilityState("srv")
	if state.Status != capability.StatusError || state.Removed != 0 {
		t.Fatalf("state = %+v", state)
	}
	store := capability.NewStore(dir, "srv")
	if _, err := store.LoadPending(); err == nil {
		t.Fatal("failed discovery produced a removal pending report")
	}
}

func TestApplyCapabilityIntegrityObserveExposesChanges(t *testing.T) {
	g, _ := testIntegrityGateway(t, capability.ModeObserve, capability.InitialTOFU)
	initial := []upstream.Snapshot{{
		Name:    "srv",
		Enabled: true,
		Status:  upstream.StatusReady,
		Tools:   []*mcp.Tool{integrityTool("a", "one")},
	}}
	g.applyCapabilityIntegrity(initial)
	changed := []upstream.Snapshot{{
		Name:    "srv",
		Enabled: true,
		Status:  upstream.StatusReady,
		Tools:   []*mcp.Tool{integrityTool("a", "two")},
	}}
	out := g.applyCapabilityIntegrity(changed)
	if len(out[0].Tools) != 1 || out[0].Tools[0].Description != "two" {
		t.Fatalf("observe did not expose changed tool: %+v", out[0].Tools)
	}
	state, _ := g.CapabilityState("srv")
	if state.Status != capability.StatusObserve || state.Pending != 1 {
		t.Fatalf("state = %+v", state)
	}
}
