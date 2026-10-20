// Package gateway implements Outpost's agent-facing MCP server. It aggregates
// the tools, prompts and resources of every connected upstream, exposes them
// under namespaced names, and forwards operations back to the owning server.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/router"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/ADPer0705/outpost/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	cacheTTLList     = 30_000  // ms
	cacheTTLDiscover = 300_000 // ms
)

// Gateway is the agent-facing MCP server.
type Gateway struct {
	cfg     *config.Config
	mgr     *upstream.Manager
	log     *slog.Logger
	metrics *telemetry.Metrics
	bus     *telemetry.Bus
	router  *router.Router
	chain   *interceptor.Chain
	server  *mcp.Server

	refreshMu           sync.Mutex
	mu                  sync.RWMutex
	registeredTools     map[string]string
	registeredPrompts   map[string]string
	registeredResources map[string]string
	registeredTemplates map[string]string
}

// New constructs the gateway and its MCP server. Call Refresh to populate the
// registry from upstream snapshots.
func New(
	cfg *config.Config,
	mgr *upstream.Manager,
	log *slog.Logger,
	metrics *telemetry.Metrics,
	bus *telemetry.Bus,
	chain *interceptor.Chain,
) *Gateway {
	g := &Gateway{
		cfg:                 cfg,
		mgr:                 mgr,
		log:                 log,
		metrics:             metrics,
		bus:                 bus,
		router:              router.New(cfg.NamespaceSeparator),
		chain:               chain,
		registeredTools:     map[string]string{},
		registeredPrompts:   map[string]string{},
		registeredResources: map[string]string{},
		registeredTemplates: map[string]string{},
	}

	g.server = mcp.NewServer(
		&mcp.Implementation{Name: "outpost", Title: "Outpost MCP Proxy", Version: version.Version},
		&mcp.ServerOptions{
			Instructions: "Outpost aggregates multiple MCP servers. Tools and prompts are named " +
				"<server>" + cfg.NamespaceSeparator + "<name>, and resource URIs are exposed under the " +
				"outpost:// scheme. Use the outpost_* tools to discover servers and services.",
			Logger: telemetry.WithMinLevel(log, slog.LevelWarn),
			// SupportedProtocolVersions is intentionally left unset: the SDK
			// advertises every revision it implements and negotiates with each
			// client independently.
			Capabilities: &mcp.ServerCapabilities{
				Tools:     &mcp.ToolCapabilities{ListChanged: true},
				Prompts:   &mcp.PromptCapabilities{ListChanged: true},
				Resources: &mcp.ResourceCapabilities{ListChanged: true},
			},
			CompletionHandler: g.handleComplete,
			SetCacheable:      setCacheable,
		},
	)

	g.registerBuiltins()
	return g
}

// Server returns the underlying MCP server.
func (g *Gateway) Server() *mcp.Server { return g.server }

// Refresh reconciles the exposed registry with the current upstream snapshots.
// It is serialized so that concurrent notifications cannot interleave the
// routing table and the registered feature set.
func (g *Gateway) Refresh() {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()

	snaps := g.mgr.Snapshot()

	desiredTools := map[string]*mcp.Tool{}
	desiredPrompts := map[string]*mcp.Prompt{}
	desiredResources := map[string]*mcp.Resource{}
	desiredTemplates := map[string]*mcp.ResourceTemplate{}

	var toolRoutes, promptRoutes, resourceRoutes, templateRoutes []router.Route

	for _, s := range snaps {
		if s.Status != upstream.StatusReady {
			continue
		}
		for _, t := range s.Tools {
			if t == nil {
				g.log.Warn("skipping nil tool", "server", s.Name)
				continue
			}
			name := g.router.ExposeTool(s.Name, t.Name)
			if !validExposedName(name) || g.isBuiltin(name) {
				g.log.Warn("skipping tool with unusable exposed name", "server", s.Name, "tool", t.Name, "exposed", name)
				continue
			}
			if _, exists := desiredTools[name]; exists {
				g.log.Warn("skipping tool with duplicate exposed name", "server", s.Name, "tool", t.Name, "exposed", name)
				continue
			}
			nt := *t
			nt.Name = name
			nt.Description = annotate(s.Name, t.Description)
			if nt.InputSchema == nil {
				nt.InputSchema = map[string]any{"type": "object"}
			}
			if !validToolSchema(nt.InputSchema) {
				g.log.Warn("skipping tool with invalid input schema", "server", s.Name, "tool", t.Name)
				continue
			}
			desiredTools[name] = &nt
			toolRoutes = append(toolRoutes, router.Route{Server: s.Name, Original: t.Name})
		}
		for _, p := range s.Prompts {
			if p == nil {
				g.log.Warn("skipping nil prompt", "server", s.Name)
				continue
			}
			name := g.router.ExposePrompt(s.Name, p.Name)
			if !validExposedName(name) || g.isBuiltin(name) {
				g.log.Warn("skipping prompt with unusable exposed name", "server", s.Name, "prompt", p.Name, "exposed", name)
				continue
			}
			if _, exists := desiredPrompts[name]; exists {
				g.log.Warn("skipping prompt with duplicate exposed name", "server", s.Name, "prompt", p.Name, "exposed", name)
				continue
			}
			np := *p
			np.Name = name
			np.Description = annotate(s.Name, p.Description)
			desiredPrompts[name] = &np
			promptRoutes = append(promptRoutes, router.Route{Server: s.Name, Original: p.Name})
		}
		for _, r := range s.Resources {
			if r == nil {
				g.log.Warn("skipping nil resource", "server", s.Name)
				continue
			}
			uri := g.router.ExposeResource(s.Name, r.URI)
			if _, err := url.Parse(uri); err != nil {
				g.log.Warn("skipping resource with invalid exposed URI", "server", s.Name, "uri", r.URI, "exposed", uri, "error", err)
				continue
			}
			if _, exists := desiredResources[uri]; exists {
				g.log.Warn("skipping resource with duplicate exposed URI", "server", s.Name, "uri", r.URI, "exposed", uri)
				continue
			}
			nr := *r
			nr.URI = uri
			nr.Name = g.router.ExposePrompt(s.Name, r.Name)
			nr.Description = annotate(s.Name, r.Description)
			desiredResources[uri] = &nr
			resourceRoutes = append(resourceRoutes, router.Route{Server: s.Name, Original: r.URI})
		}
		for _, t := range s.ResourceTemplates {
			if t == nil {
				g.log.Warn("skipping nil resource template", "server", s.Name)
				continue
			}
			uri := g.router.ExposeResource(s.Name, t.URITemplate)
			if !router.ValidResourceTemplate(uri) {
				g.log.Warn("skipping invalid resource template", "server", s.Name, "template", t.URITemplate, "exposed", uri)
				continue
			}
			if _, exists := desiredTemplates[uri]; exists {
				g.log.Warn("skipping resource template with duplicate exposed URI", "server", s.Name, "template", t.URITemplate, "exposed", uri)
				continue
			}
			nt := *t
			nt.URITemplate = uri
			nt.Name = g.router.ExposePrompt(s.Name, t.Name)
			nt.Description = annotate(s.Name, t.Description)
			desiredTemplates[uri] = &nt
			templateRoutes = append(templateRoutes, router.Route{Server: s.Name, Original: t.URITemplate})
		}
	}

	// Publish the new routing table before exposing the items so that a call
	// arriving immediately after a list_changed can resolve.
	g.router.Rebuild(toolRoutes, promptRoutes, resourceRoutes, templateRoutes)

	g.mu.Lock()
	defer g.mu.Unlock()

	reconcile(g.registeredTools, desiredTools, "tool", g.log,
		func(name string) { g.server.RemoveTools(name) },
		func(_ string, tool *mcp.Tool) bool { return g.addTool(tool) })
	reconcile(g.registeredPrompts, desiredPrompts, "prompt", g.log,
		func(name string) { g.server.RemovePrompts(name) },
		func(_ string, prompt *mcp.Prompt) bool {
			g.server.AddPrompt(prompt, g.handlePrompt)
			return true
		})
	reconcile(g.registeredResources, desiredResources, "resource", g.log,
		func(uri string) { g.server.RemoveResources(uri) },
		func(_ string, resource *mcp.Resource) bool {
			g.server.AddResource(resource, g.handleResource)
			return true
		})
	reconcile(g.registeredTemplates, desiredTemplates, "resource template", g.log,
		func(uri string) { g.server.RemoveResourceTemplates(uri) },
		func(_ string, template *mcp.ResourceTemplate) bool {
			g.server.AddResourceTemplate(template, g.handleResource)
			return true
		})

	if g.bus != nil {
		g.bus.Publish(telemetry.EventRefresh, map[string]any{
			"tools":     len(desiredTools),
			"prompts":   len(desiredPrompts),
			"resources": len(desiredResources),
			"templates": len(desiredTemplates),
		})
	}
	g.log.Debug("gateway registry refreshed",
		"servers", len(snaps),
		"tools", len(desiredTools),
		"prompts", len(desiredPrompts),
		"resources", len(desiredResources),
		"templates", len(desiredTemplates),
	)
}

// reconcile removes items that disappeared, adds new items, and replaces
// existing items whose definitions changed. Definitions are compared by their
// JSON representation, which is stable for the protocol value types.
func reconcile[T any](
	registered map[string]string,
	desired map[string]T,
	kind string,
	log *slog.Logger,
	remove func(string),
	add func(string, T) bool,
) {
	for name := range registered {
		if _, ok := desired[name]; !ok {
			remove(name)
			delete(registered, name)
		}
	}
	for name, item := range desired {
		fingerprint, err := fingerprint(item)
		if err != nil {
			log.Warn("skipping item that cannot be fingerprinted", "kind", kind, "name", name, "error", err)
			if _, ok := registered[name]; ok {
				remove(name)
				delete(registered, name)
			}
			continue
		}
		if previous, ok := registered[name]; ok && previous == fingerprint {
			continue
		}
		if add(name, item) {
			registered[name] = fingerprint
		} else {
			delete(registered, name)
		}
	}
}

func fingerprint(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (g *Gateway) handleTool(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if req.Params == nil {
		return toolErrorf("outpost: tool call params are required")
	}
	route, ok := g.router.ResolveTool(req.Params.Name)
	if !ok {
		return toolErrorf("outpost: unknown tool %q", req.Params.Name)
	}
	ev, err := g.begin(ctx, req, "tools/call", route.Server, route.Original, req.Params, false)
	if err != nil {
		return toolErrorf("outpost: request blocked: %v", err)
	}
	params := &mcp.CallToolParams{
		Name:           route.Original,
		Arguments:      req.Params.Arguments,
		InputResponses: req.Params.InputResponses,
		RequestState:   req.Params.RequestState,
	}
	params.Meta = req.Params.Meta
	res, err := g.mgr.CallTool(ctx, route.Server, params)
	if err == nil {
		g.rewriteCallToolResult(route.Server, res)
	}
	g.finish(ctx, ev, res, err)
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (g *Gateway) handlePrompt(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	if req.Params == nil {
		return nil, fmt.Errorf("outpost: prompt params are required")
	}
	route, ok := g.router.ResolvePrompt(req.Params.Name)
	if !ok {
		return nil, fmt.Errorf("outpost: unknown prompt %q", req.Params.Name)
	}
	ev, err := g.begin(ctx, req, "prompts/get", route.Server, route.Original, req.Params, false)
	if err != nil {
		return nil, fmt.Errorf("outpost: request blocked: %w", err)
	}
	params := &mcp.GetPromptParams{
		Name:           route.Original,
		Arguments:      req.Params.Arguments,
		InputResponses: req.Params.InputResponses,
		RequestState:   req.Params.RequestState,
	}
	params.Meta = req.Params.Meta
	res, err := g.mgr.GetPrompt(ctx, route.Server, params)
	if err == nil {
		g.rewritePromptResult(route.Server, res)
	}
	g.finish(ctx, ev, res, err)
	return res, err
}

func (g *Gateway) handleResource(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	if req.Params == nil {
		return nil, fmt.Errorf("outpost: resource params are required")
	}
	route, ok := g.router.ResolveResource(req.Params.URI)
	if !ok {
		return nil, fmt.Errorf("outpost: unknown resource %q", req.Params.URI)
	}
	ev, err := g.begin(ctx, req, "resources/read", route.Server, route.Original, req.Params, false)
	if err != nil {
		return nil, fmt.Errorf("outpost: request blocked: %w", err)
	}
	params := &mcp.ReadResourceParams{
		URI:            route.Original,
		InputResponses: req.Params.InputResponses,
		RequestState:   req.Params.RequestState,
	}
	params.Meta = req.Params.Meta
	res, err := g.mgr.ReadResource(ctx, route.Server, params)
	if err == nil {
		g.rewriteReadResourceResult(route.Server, res)
	}
	g.finish(ctx, ev, res, err)
	return res, err
}

func (g *Gateway) handleComplete(ctx context.Context, req *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
	if req.Params == nil || req.Params.Ref == nil {
		return nil, fmt.Errorf("outpost: completion reference is required")
	}
	params := *req.Params
	ref := *req.Params.Ref

	var route router.Route
	var ok bool
	switch ref.Type {
	case "ref/prompt":
		route, ok = g.router.ResolvePrompt(ref.Name)
		if ok {
			ref.Name = route.Original
		}
	case "ref/resource":
		route, ok = g.router.ResolveResourceTemplate(ref.URI)
		if !ok {
			route, ok = g.router.ResolveResource(ref.URI)
		}
		if ok {
			ref.URI = route.Original
		}
	default:
		return nil, fmt.Errorf("outpost: unsupported completion reference type %q", ref.Type)
	}
	if !ok {
		return nil, fmt.Errorf("outpost: unknown completion reference")
	}
	params.Ref = &ref

	ev, err := g.begin(ctx, req, "completion/complete", route.Server, route.Original, &params, false)
	if err != nil {
		return nil, fmt.Errorf("outpost: request blocked: %w", err)
	}
	res, err := g.mgr.Complete(ctx, route.Server, &params)
	g.finish(ctx, ev, res, err)
	return res, err
}

// The following helpers rewrite resource URIs in results so the agent always
// sees the outpost:// namespace, even when a tool or prompt embeds a resource.
func (g *Gateway) rewriteCallToolResult(server string, res *mcp.CallToolResult) {
	if res == nil {
		return
	}
	for _, content := range res.Content {
		g.rewriteContent(server, content)
	}
}

func (g *Gateway) rewritePromptResult(server string, res *mcp.GetPromptResult) {
	if res == nil {
		return
	}
	for _, message := range res.Messages {
		if message == nil {
			continue
		}
		g.rewriteContent(server, message.Content)
	}
}

func (g *Gateway) rewriteReadResourceResult(server string, res *mcp.ReadResourceResult) {
	if res == nil {
		return
	}
	for _, content := range res.Contents {
		if content == nil {
			continue
		}
		content.URI = g.exposeResultResource(server, content.URI)
	}
}

func (g *Gateway) rewriteContent(server string, content mcp.Content) {
	switch c := content.(type) {
	case *mcp.ResourceLink:
		if c != nil {
			c.URI = g.exposeResultResource(server, c.URI)
		}
	case *mcp.EmbeddedResource:
		if c != nil && c.Resource != nil {
			c.Resource.URI = g.exposeResultResource(server, c.Resource.URI)
		}
	}
}

func (g *Gateway) exposeResultResource(server, uri string) string {
	if uri == "" {
		return uri
	}
	return g.router.ExposeResource(server, uri)
}

// begin creates the request event and runs the before phase. A rejected
// request is recorded as blocked and its after phase is still run so audit
// and metrics observe the outcome.
func (g *Gateway) begin(ctx context.Context, req mcp.Request, method, server, tool string, payload any, internal bool) (*interceptor.Event, error) {
	ev := g.newEvent(req, method, server, tool, payload)
	ev.Internal = internal
	if err := g.chain.Before(ctx, ev); err != nil {
		ev.Phase = interceptor.PhaseBlocked
		ev.OK = false
		ev.Err = err
		ev.Duration = time.Since(ev.Time)
		g.chain.After(ctx, ev)
		g.publishToolEvent(ev)
		return ev, err
	}
	return ev, nil
}

// errToolResult marks a tools/call result whose IsError flag is set. The
// request itself succeeded, but the tool reported a failure to the agent.
var errToolResult = errors.New("tool returned an error result")

// finish records a completed upstream exchange and runs the after phase.
func (g *Gateway) finish(ctx context.Context, ev *interceptor.Event, payload any, err error) {
	if err == nil {
		if result, ok := payload.(*mcp.CallToolResult); ok && result.IsError {
			err = errToolResult
		}
	}
	ev.Phase = interceptor.PhaseUpstreamResult
	ev.OK = err == nil
	ev.Err = err
	ev.Payload = payload
	ev.Duration = time.Since(ev.Time)
	g.chain.After(ctx, ev)
	g.publishToolEvent(ev)
}

func (g *Gateway) publishToolEvent(ev *interceptor.Event) {
	if g.bus == nil || ev.Method != "tools/call" {
		return
	}
	data := map[string]any{
		"agent":       ev.Agent,
		"client":      ev.Client,
		"server":      ev.Server,
		"tool":        ev.Tool,
		"ok":          ev.OK,
		"duration_ms": ev.Duration.Milliseconds(),
	}
	if ev.Internal {
		data["internal"] = true
	}
	if ev.Err != nil {
		data["error"] = ev.Err.Error()
	}
	g.bus.Publish(telemetry.EventToolCall, data)
}

func (g *Gateway) newEvent(req mcp.Request, method, server, tool string, payload any) *interceptor.Event {
	ev := &interceptor.Event{
		Phase:   interceptor.PhaseClientRequest,
		Time:    time.Now().UTC(),
		Server:  server,
		Method:  method,
		Tool:    tool,
		Payload: payload,
	}
	if session := req.GetSession(); session != nil {
		ev.SessionID = session.ID()
	}
	if sr, ok := req.(interface {
		ProtocolVersion() string
		ClientInfo() *mcp.Implementation
	}); ok {
		ev.ProtocolVersion = sr.ProtocolVersion()
		if ci := sr.ClientInfo(); ci != nil {
			ev.Client = ci.Name + "/" + ci.Version
		}
	}
	if extra := req.GetExtra(); extra != nil && extra.TokenInfo != nil {
		if v, ok := extra.TokenInfo.Extra["agent"].(string); ok {
			ev.Agent = v
		} else {
			ev.Agent = extra.TokenInfo.UserID
		}
	}
	if ev.Agent == "" {
		if sr, ok := req.(interface{ ClientInfo() *mcp.Implementation }); ok {
			if ci := sr.ClientInfo(); ci != nil && ci.Name != "" {
				ev.Agent = ci.Name
			}
		}
	}
	if ev.Agent == "" {
		ev.Agent = "anonymous"
	}
	return ev
}

func (g *Gateway) isBuiltin(name string) bool {
	_, ok := builtinNames[name]
	return ok
}

// addTool registers a tool and turns the SDK's validation panics into a skip.
// AddTool validates the schema and header annotations before mutating the
// server, so recovering here cannot leave the SDK's registry locked or
// half-updated.
func (g *Gateway) addTool(tool *mcp.Tool) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			g.log.Warn("skipping tool rejected by MCP SDK", "tool", tool.Name, "error", fmt.Sprint(r))
			ok = false
		}
	}()
	g.server.AddTool(tool, g.handleTool)
	return true
}

// validToolSchema reports whether a tool input schema is a JSON object, which
// is the only shape the MCP SDK accepts. Marshaling also rejects values that
// cannot be sent over the wire.
func validToolSchema(schema any) bool {
	data, err := json.Marshal(schema)
	if err != nil {
		return false
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return false
	}
	typ, _ := root["type"].(string)
	return typ == "object"
}

// validExposedName mirrors the SDK's tool-name constraint so we never hand the
// server an unusable name.
func validExposedName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.':
		default:
			return false
		}
	}
	return true
}

func annotate(server, desc string) string {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return "[" + server + "]"
	}
	return "[" + server + "] " + desc
}

func toolErrorf(format string, args ...any) (*mcp.CallToolResult, error) {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}},
	}, nil
}

func setCacheable(_ context.Context, req mcp.Request, c *mcp.Cacheable) {
	switch req.(type) {
	case *mcp.ListToolsRequest, *mcp.ListPromptsRequest,
		*mcp.ListResourcesRequest, *mcp.ListResourceTemplatesRequest:
		c.TTLMs = cacheTTLList
		c.CacheScope = "public"
	case *mcp.DiscoverRequest:
		c.TTLMs = cacheTTLDiscover
		c.CacheScope = "public"
	default:
		// resources/read and anything else: no caching hint.
	}
}

// sortedSnapshots is a helper for deterministic status output.
func sortedSnapshots(snaps []upstream.Snapshot) []upstream.Snapshot {
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Name < snaps[j].Name })
	return snaps
}
