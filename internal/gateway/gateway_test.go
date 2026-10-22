package gateway

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/authorization"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/router"
	"github.com/ADPer0705/outpost/internal/security"
	"github.com/ADPer0705/outpost/internal/security/mcpguard"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const gatewayTestMarker = "OUTPOST_GATEWAY_INJECTION"

type gatewayTestDetector struct{}

func (gatewayTestDetector) Name() string { return "gateway-test" }
func (gatewayTestDetector) Probe(context.Context) (security.DetectorInfo, error) {
	return security.DetectorInfo{
		Model:  "gateway-test",
		Labels: []string{security.LabelSafe, security.LabelInjection},
	}, nil
}
func (gatewayTestDetector) Detect(_ context.Context, texts []string) ([]security.Assessment, error) {
	out := make([]security.Assessment, len(texts))
	for i, text := range texts {
		if strings.Contains(text, gatewayTestMarker) {
			out[i] = security.Assessment{Label: security.LabelInjection, Score: 0.99}
			continue
		}
		out[i] = security.Assessment{Label: security.LabelSafe, Score: 0.01}
	}
	return out, nil
}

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

func TestSanitizeServerMetaScansProtocolVersion(t *testing.T) {
	inspector, err := security.NewInspector(security.InspectorOptions{Detector: gatewayTestDetector{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := inspector.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{
		scanner: mcpguard.New(inspector),
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	safe := g.sanitizeServerMeta(context.Background(), upstream.Snapshot{
		Name:            "server",
		ProtocolVersion: "2025-11-25-" + gatewayTestMarker,
	})
	if safe.ProtocolVersion != mcpguard.Placeholder {
		t.Fatalf("protocol version = %q, want placeholder", safe.ProtocolVersion)
	}
}

func TestRecordMetadataDecisionCountsAllowedItems(t *testing.T) {
	metrics := telemetry.NewMetrics()
	g := &Gateway{
		metrics: metrics,
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	g.recordMetadataDecision("server", "tool", "safe", security.Decision{Action: security.ActionAllow})

	var buf bytes.Buffer
	if err := metrics.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	want := `outpost_security_metadata_scans_total{kind="tool",outcome="allow",policy="prompt_injection"} 1`
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("metrics missing %q:\n%s", want, buf.String())
	}
}

func TestExposedFeaturesOnlyReportsRegistered(t *testing.T) {
	g := &Gateway{router: router.New("__")}
	v := &principalView{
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
	tools, _, _, _ := g.exposedFeatures(v, snap)
	if len(tools) != 1 || tools[0] != "s__ok" {
		t.Fatalf("tools = %v", tools)
	}
	snap.Status = upstream.StatusDegraded
	if tools, _, _, _ := g.exposedFeatures(v, snap); len(tools) != 0 {
		t.Fatalf("degraded server exposed tools: %v", tools)
	}
}

func TestReconcileViewFiltersCapabilities(t *testing.T) {
	cfg := config.Default()
	cfg.Authorization = config.Authorization{
		Default: config.AuthorizationDeny,
		Agents: map[string]*config.AuthorizationPrincipal{
			"alice": {
				Allow: []config.AuthorizationRule{{
					Server: "echo",
					Kinds:  []string{config.AuthorizationKindTool},
					Names:  []string{"echo__echo"},
				}},
			},
		},
	}
	g := &Gateway{
		cfg:        cfg,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		router:     router.New("__"),
		authorizer: authorization.New(cfg.Authorization),
	}
	v := g.newViewWithOptions(authorization.Agent("alice"), false)
	tools := map[string]*mcp.Tool{
		"echo__echo":   {Name: "echo__echo", InputSchema: map[string]any{"type": "object"}},
		"echo__secret": {Name: "echo__secret", InputSchema: map[string]any{"type": "object"}},
	}
	routes := map[string]router.Route{
		"echo__echo":   {Server: "echo", Original: "echo"},
		"echo__secret": {Server: "echo", Original: "secret"},
	}
	g.reconcileView(v, tools, nil, nil, nil, routes, nil, nil, nil)
	if _, ok := v.registeredTools["echo__echo"]; !ok {
		t.Fatal("allowed tool was not registered")
	}
	if _, ok := v.registeredTools["echo__secret"]; ok {
		t.Fatal("denied tool was registered")
	}
}

func TestAuthorizationDecisionMetric(t *testing.T) {
	var buf bytes.Buffer
	g := &Gateway{metrics: telemetry.NewMetrics()}
	v := &principalView{subject: authorization.Agent("alice")}
	g.observeAuthorization(v, "tools/call", config.AuthorizationKindTool, "echo", "echo__secret",
		authorization.Decision{Allowed: false, Source: "deny"})
	if err := g.metrics.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	want := `outpost_authorization_decisions_total{agent="alice",agent_kind="agent",kind="tool",result="deny",server="echo",source="deny"} 1`
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("metrics missing %q:\n%s", want, buf.String())
	}
}
