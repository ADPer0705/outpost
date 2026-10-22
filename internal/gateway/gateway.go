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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/authorization"
	"github.com/ADPer0705/outpost/internal/capability"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/router"
	"github.com/ADPer0705/outpost/internal/security"
	"github.com/ADPer0705/outpost/internal/security/mcpguard"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/ADPer0705/outpost/internal/version"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	cacheTTLList     = 30_000  // ms
	cacheTTLDiscover = 300_000 // ms

	// metadataScanTimeout bounds one registry reconciliation. If the detector
	// cannot scan metadata in time, affected items are quarantined.
	metadataScanTimeout = 2 * time.Minute
)

// Gateway is the agent-facing MCP server.
type Gateway struct {
	cfg        *config.Config
	mgr        *upstream.Manager
	log        *slog.Logger
	metrics    *telemetry.Metrics
	bus        *telemetry.Bus
	router     *router.Router
	chain      *interceptor.Chain
	scanner    *mcpguard.Scanner
	integrity  *capability.Manager
	audit      *telemetry.Audit
	authorizer *authorization.Policy

	// views holds one isolated MCP server per principal. A capability is
	// registered only on views whose policy allows it, so list, discover,
	// notification and cache state cannot leak across principals.
	views  map[string]*principalView
	denied *principalView

	refreshMu  sync.Mutex
	metaMu     sync.RWMutex
	serverMeta map[string]safeServerMeta

	capMu     sync.RWMutex
	capStates map[string]capability.State
	capSig    map[string]string
}

// principalView is one principal's isolated MCP server and registered feature
// set. registered* is guarded by mu because discovery tools and refresh run
// concurrently.
type principalView struct {
	subject      authorization.Subject
	server       *mcp.Server
	allowRefresh bool

	mu                  sync.RWMutex
	registeredTools     map[string]string
	registeredPrompts   map[string]string
	registeredResources map[string]string
	registeredTemplates map[string]string
}

// registered reports whether the named capability is actually exposed in this
// view. Policy checks alone are not enough for completion requests: those are
// handled by the SDK without its per-item registration lookup.
func (v *principalView) registered(kind, name string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	switch kind {
	case router.KindTool:
		_, ok := v.registeredTools[name]
		return ok
	case router.KindPrompt:
		_, ok := v.registeredPrompts[name]
		return ok
	case router.KindResource:
		_, ok := v.registeredResources[name]
		return ok
	case router.KindTemplate:
		_, ok := v.registeredTemplates[name]
		return ok
	default:
		return false
	}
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
	scanner *mcpguard.Scanner,
	integrity *capability.Manager,
	audit *telemetry.Audit,
) *Gateway {
	g := &Gateway{
		cfg:        cfg,
		mgr:        mgr,
		log:        log,
		metrics:    metrics,
		bus:        bus,
		router:     router.New(cfg.NamespaceSeparator),
		chain:      chain,
		scanner:    scanner,
		integrity:  integrity,
		audit:      audit,
		authorizer: authorization.New(cfg.Authorization),
		views:      map[string]*principalView{},
		serverMeta: map[string]safeServerMeta{},
		capStates:  map[string]capability.State{},
		capSig:     map[string]string{},
	}

	for _, agent := range cfg.Agents {
		g.views[authorization.Agent(agent.Name).Key()] = g.newView(authorization.Agent(agent.Name))
	}
	g.views[authorization.Stdio().Key()] = g.newView(authorization.Stdio())
	g.views[authorization.Anonymous().Key()] = g.newView(authorization.Anonymous())

	// An authenticated request that cannot be mapped to a configured agent
	// gets an empty server rather than a permissive fallback.
	g.denied = g.newEmptyView(authorization.Unknown())
	return g
}

func (g *Gateway) newView(subject authorization.Subject) *principalView {
	allowRefresh := g.authorizer.Allowed(subject, config.AuthorizationKindTool,
		config.AuthorizationServerOutpost, ToolRefresh)
	return g.newViewWithOptions(subject, allowRefresh)
}

func (g *Gateway) newEmptyView(subject authorization.Subject) *principalView {
	return g.newViewWithOptions(subject, false)
}

func (g *Gateway) newViewWithOptions(subject authorization.Subject, allowRefresh bool) *principalView {
	v := &principalView{
		subject:             subject,
		allowRefresh:        allowRefresh,
		registeredTools:     map[string]string{},
		registeredPrompts:   map[string]string{},
		registeredResources: map[string]string{},
		registeredTemplates: map[string]string{},
	}
	v.server = mcp.NewServer(
		&mcp.Implementation{Name: "outpost", Title: "Outpost MCP Proxy", Version: version.Version},
		&mcp.ServerOptions{
			Instructions: "Outpost aggregates multiple MCP servers. Tools and prompts are named " +
				"<server>" + g.cfg.NamespaceSeparator + "<name>, and resource URIs are exposed under the " +
				"outpost:// scheme. Use the outpost_* tools to discover servers and services.",
			Logger: telemetry.WithMinLevel(g.log, slog.LevelWarn),
			// SupportedProtocolVersions is intentionally left unset: the SDK
			// advertises every revision it implements and negotiates with each
			// client independently.
			Capabilities: &mcp.ServerCapabilities{
				Tools:     &mcp.ToolCapabilities{ListChanged: true},
				Prompts:   &mcp.PromptCapabilities{ListChanged: true},
				Resources: &mcp.ResourceCapabilities{ListChanged: true},
			},
			CompletionHandler: func(ctx context.Context, req *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
				return g.handleComplete(v, ctx, req)
			},
			SetCacheable: setCacheable,
		},
	)
	v.server.AddReceivingMiddleware(g.rejectUnknown)
	v.server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return g.authorizeRequest(v, next)
	})
	g.registerBuiltins(v)
	return v
}

// Server returns the local stdio MCP server. It exists for the stdio transport
// and for tests; HTTP must select a view per request.
func (g *Gateway) Server() *mcp.Server { return g.StdioServer() }

// StdioServer returns the fixed local stdio view.
func (g *Gateway) StdioServer() *mcp.Server {
	if v := g.views[authorization.Stdio().Key()]; v != nil {
		return v.server
	}
	return g.denied.server
}

// AgentServer returns the isolated view for a configured agent.
func (g *Gateway) AgentServer(name string) *mcp.Server {
	if v := g.views[authorization.Agent(name).Key()]; v != nil {
		return v.server
	}
	return nil
}

// AnonymousServer returns the unauthenticated HTTP view. It is the only view
// used when no agents are configured.
func (g *Gateway) AnonymousServer() *mcp.Server {
	if v := g.views[authorization.Anonymous().Key()]; v != nil {
		return v.server
	}
	return g.denied.server
}

// DeniedServer returns an empty fail-closed server for an identity that cannot
// be mapped to a configured principal.
func (g *Gateway) DeniedServer() *mcp.Server { return g.denied.server }

// CapabilityState returns the latest integrity state for a server.
func (g *Gateway) CapabilityState(server string) (capability.State, bool) {
	g.capMu.RLock()
	defer g.capMu.RUnlock()
	state, ok := g.capStates[server]
	return state, ok
}

// CapabilityStates returns a copy of all per-server integrity states.
func (g *Gateway) CapabilityStates() map[string]capability.State {
	g.capMu.RLock()
	defer g.capMu.RUnlock()
	out := make(map[string]capability.State, len(g.capStates))
	for server, state := range g.capStates {
		out[server] = state
	}
	return out
}

// CapabilityMode returns the configured enforcement mode.
func (g *Gateway) CapabilityMode() string {
	if g.integrity == nil {
		return ""
	}
	return g.integrity.Mode()
}

// applyCapabilityIntegrity replaces raw upstream inventories with the items
// that capability integrity permits. It runs before mcpguard sanitization so
// fingerprints are always computed from the upstream's original definitions.
func (g *Gateway) applyCapabilityIntegrity(snaps []upstream.Snapshot) []upstream.Snapshot {
	if g.integrity == nil {
		return snaps
	}
	out := make([]upstream.Snapshot, len(snaps))
	copy(out, snaps)
	states := make(map[string]capability.State)
	for i := range out {
		s := &out[i]
		if !s.Enabled || s.Status != upstream.StatusReady {
			continue
		}
		result := g.integrity.Evaluate(s.Name, capability.Inventory{
			Tools:        s.Tools,
			Prompts:      s.Prompts,
			Resources:    s.Resources,
			Templates:    s.ResourceTemplates,
			Instructions: s.Instructions,
			Incomplete:   s.DiscoveryErrors,
		})
		states[s.Name] = result.State
		s.Tools = result.Inventory.Tools
		s.Prompts = result.Inventory.Prompts
		s.Resources = result.Inventory.Resources
		s.ResourceTemplates = result.Inventory.Templates
		s.Instructions = result.Inventory.Instructions
		g.recordCapabilityResult(s.Name, result)
	}
	g.capMu.Lock()
	g.capStates = states
	g.capMu.Unlock()
	return out
}

func (g *Gateway) recordCapabilityResult(server string, result capability.Result) {
	signature := capabilityResultSignature(result)
	g.capMu.Lock()
	if g.capSig == nil {
		g.capSig = map[string]string{}
	}
	previous, seen := g.capSig[server]
	g.capSig[server] = signature
	g.capMu.Unlock()
	if seen && previous == signature {
		return
	}

	labels := telemetry.Labels{"server": server, "mode": result.State.Mode}
	if g.metrics != nil {
		g.metrics.SetGauge("outpost_capability_pending",
			"Capability additions or changes awaiting approval.",
			labels, float64(result.State.Pending))
		g.metrics.SetGauge("outpost_capability_removed",
			"Capabilities present in the trusted baseline but no longer upstream.",
			labels, float64(result.State.Removed))
		errorValue := 0.0
		if result.State.Status == capability.StatusError {
			errorValue = 1
		}
		g.metrics.SetGauge("outpost_capability_error",
			"Whether capability integrity is in an error state (1) or not (0).",
			labels, errorValue)
	}
	if result.State.Error != "" && g.log != nil {
		g.log.Warn("capability integrity error",
			"server", server,
			"mode", result.State.Mode,
			"error", result.State.Error,
			"pending", result.State.Pending,
			"removed", result.State.Removed)
	}
	for _, change := range result.Changes {
		itemHash := "sha256:" + security.HashText(change.Kind+":"+change.Key)
		item := logIdentifier(change.Key, false)
		if g.log != nil {
			g.log.Warn("capability integrity change",
				"server", server,
				"kind", change.Kind,
				"item", item,
				"change", change.Change,
				"old_hash", change.OldHash,
				"new_hash", change.NewHash,
				"pending", result.State.Pending,
				"removed", result.State.Removed,
				"mode", result.State.Mode)
		}
		if g.metrics != nil {
			g.metrics.IncCounter("outpost_capability_changes_total",
				"Capability additions, changes and removals observed by Outpost.",
				telemetry.Labels{
					"server": server,
					"kind":   change.Kind,
					"change": change.Change,
					"mode":   result.State.Mode,
				})
		}
		if g.bus != nil {
			g.bus.Publish(telemetry.EventCapabilityChange, map[string]any{
				"server":    server,
				"kind":      change.Kind,
				"item":      item,
				"item_hash": itemHash,
				"change":    change.Change,
				"old_hash":  change.OldHash,
				"new_hash":  change.NewHash,
				"pending":   result.State.Pending,
				"removed":   result.State.Removed,
				"mode":      result.State.Mode,
				"status":    result.State.Status,
			})
		}
		if g.audit != nil {
			_ = g.audit.Write(telemetry.AuditEvent{
				Server:    server,
				Method:    "capabilities/refresh",
				Direction: telemetry.DirectionInternal,
				OK:        result.State.Status != capability.StatusError,
				Error:     result.State.Error,
				Capability: &telemetry.CapabilityEvent{
					Change:     change.Change,
					Kind:       change.Kind,
					ItemSHA256: itemHash,
					OldSHA256:  change.OldHash,
					NewSHA256:  change.NewHash,
					Mode:       result.State.Mode,
					Status:     result.State.Status,
				},
			})
		}
	}
	if len(result.Changes) == 0 && result.State.Error != "" && g.audit != nil {
		_ = g.audit.Write(telemetry.AuditEvent{
			Server:    server,
			Method:    "capabilities/refresh",
			Direction: telemetry.DirectionInternal,
			OK:        false,
			Error:     result.State.Error,
			Capability: &telemetry.CapabilityEvent{
				Change: "error",
				Kind:   "inventory",
				Mode:   result.State.Mode,
				Status: result.State.Status,
				Error:  result.State.Error,
			},
		})
	}
}

func capabilityResultSignature(result capability.Result) string {
	var b strings.Builder
	b.WriteString(result.State.Status)
	b.WriteByte('|')
	b.WriteString(result.State.Error)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(result.State.Pending))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(result.State.Removed))
	for _, change := range result.Changes {
		b.WriteByte('|')
		b.WriteString(change.Kind)
		b.WriteByte(':')
		b.WriteString(change.Key)
		b.WriteByte(':')
		b.WriteString(change.Change)
		b.WriteByte(':')
		b.WriteString(change.OldHash)
		b.WriteByte(':')
		b.WriteString(change.NewHash)
	}
	return b.String()
}

// Refresh reconciles the exposed registry with the current upstream snapshots.
// It is serialized so that concurrent notifications cannot interleave the
// routing table and the registered feature set.
func (g *Gateway) Refresh() {
	g.refreshMu.Lock()
	defer g.refreshMu.Unlock()

	snaps := g.applyCapabilityIntegrity(g.mgr.Snapshot())

	scanCtx, cancel := context.WithTimeout(context.Background(), metadataScanTimeout)
	defer cancel()

	// Server-level metadata is exposed through Outpost's discovery tools, not
	// only through list responses, so scan it before publishing any snapshot.
	safeMeta := make(map[string]safeServerMeta, len(snaps))
	for _, s := range snaps {
		safeMeta[s.Name] = g.sanitizeServerMeta(scanCtx, s)
	}
	g.metaMu.Lock()
	g.serverMeta = safeMeta
	g.metaMu.Unlock()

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
			cleanTool, decision := g.scanner.SanitizeTool(scanCtx, t)
			g.recordMetadataDecision(s.Name, "tool", t.Name, decision)
			if decision.Blocked() {
				continue
			}
			t = cleanTool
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
			cleanPrompt, decision := g.scanner.SanitizePrompt(scanCtx, p)
			g.recordMetadataDecision(s.Name, "prompt", p.Name, decision)
			if decision.Blocked() {
				continue
			}
			p = cleanPrompt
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
			cleanResource, decision := g.scanner.SanitizeResource(scanCtx, r)
			g.recordMetadataDecision(s.Name, "resource", r.URI, decision)
			if decision.Blocked() {
				continue
			}
			r = cleanResource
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
			cleanTemplate, decision := g.scanner.SanitizeResourceTemplate(scanCtx, t)
			g.recordMetadataDecision(s.Name, "resource template", t.URITemplate, decision)
			if decision.Blocked() {
				continue
			}
			t = cleanTemplate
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

	toolRoute := make(map[string]router.Route, len(toolRoutes))
	for _, rt := range toolRoutes {
		toolRoute[g.router.ExposeTool(rt.Server, rt.Original)] = rt
	}
	promptRoute := make(map[string]router.Route, len(promptRoutes))
	for _, rt := range promptRoutes {
		promptRoute[g.router.ExposePrompt(rt.Server, rt.Original)] = rt
	}
	resourceRoute := make(map[string]router.Route, len(resourceRoutes))
	for _, rt := range resourceRoutes {
		resourceRoute[g.router.ExposeResource(rt.Server, rt.Original)] = rt
	}
	templateRoute := make(map[string]router.Route, len(templateRoutes))
	for _, rt := range templateRoutes {
		templateRoute[g.router.ExposeResource(rt.Server, rt.Original)] = rt
	}

	for _, v := range g.views {
		g.reconcileView(v, desiredTools, desiredPrompts, desiredResources, desiredTemplates,
			toolRoute, promptRoute, resourceRoute, templateRoute)
	}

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

// reconcileView applies policy filtering and reconciles one principal's MCP
// server. The view's mutex keeps discovery readers from observing a partially
// updated feature set.
func (g *Gateway) reconcileView(
	v *principalView,
	tools map[string]*mcp.Tool,
	prompts map[string]*mcp.Prompt,
	resources map[string]*mcp.Resource,
	templates map[string]*mcp.ResourceTemplate,
	toolRoute, promptRoute, resourceRoute, templateRoute map[string]router.Route,
) {
	allowedTools := make(map[string]*mcp.Tool)
	for name, tool := range tools {
		rt, ok := toolRoute[name]
		if ok && g.authorizer.Allowed(v.subject, config.AuthorizationKindTool, rt.Server, name) {
			allowedTools[name] = tool
		}
	}
	allowedPrompts := make(map[string]*mcp.Prompt)
	for name, prompt := range prompts {
		rt, ok := promptRoute[name]
		if ok && g.authorizer.Allowed(v.subject, config.AuthorizationKindPrompt, rt.Server, name) {
			allowedPrompts[name] = prompt
		}
	}
	allowedResources := make(map[string]*mcp.Resource)
	for uri, resource := range resources {
		rt, ok := resourceRoute[uri]
		if ok && g.authorizer.Allowed(v.subject, config.AuthorizationKindResource, rt.Server, uri) {
			allowedResources[uri] = resource
		}
	}
	allowedTemplates := make(map[string]*mcp.ResourceTemplate)
	for uri, template := range templates {
		rt, ok := templateRoute[uri]
		if ok && g.authorizer.Allowed(v.subject, config.AuthorizationKindTemplate, rt.Server, uri) {
			allowedTemplates[uri] = template
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	reconcile(v.registeredTools, allowedTools, "tool", g.log,
		func(name string) { v.server.RemoveTools(name) },
		func(_ string, tool *mcp.Tool) bool { return g.addTool(v, tool) })
	reconcile(v.registeredPrompts, allowedPrompts, "prompt", g.log,
		func(name string) { v.server.RemovePrompts(name) },
		func(_ string, prompt *mcp.Prompt) bool {
			v.server.AddPrompt(prompt, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
				return g.handlePrompt(v, ctx, req)
			})
			return true
		})
	reconcile(v.registeredResources, allowedResources, "resource", g.log,
		func(uri string) { v.server.RemoveResources(uri) },
		func(_ string, resource *mcp.Resource) bool {
			v.server.AddResource(resource, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				return g.handleResource(v, ctx, req)
			})
			return true
		})
	reconcile(v.registeredTemplates, allowedTemplates, "resource template", g.log,
		func(uri string) { v.server.RemoveResourceTemplates(uri) },
		func(_ string, template *mcp.ResourceTemplate) bool {
			v.server.AddResourceTemplate(template, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				return g.handleResource(v, ctx, req)
			})
			return true
		})
}

// safeServerMeta is the sanitized server-level metadata exposed through
// Outpost's discovery tools.
type safeServerMeta struct {
	Instructions    string
	ProtocolVersion string
	ServerInfo      *mcp.Implementation
	Error           string
}

func (g *Gateway) sanitizeServerMeta(ctx context.Context, s upstream.Snapshot) safeServerMeta {
	meta := safeServerMeta{}
	if g.scanner == nil {
		if s.Instructions != "" {
			meta.Instructions = mcpguard.Placeholder
		}
		if s.ProtocolVersion != "" {
			meta.ProtocolVersion = mcpguard.Placeholder
		}
		if s.Error != "" {
			meta.Error = mcpguard.Placeholder
		}
		return meta
	}
	if s.Instructions != "" {
		text, decision := g.scanner.SanitizeText(ctx, "server.instructions", s.Instructions)
		g.recordMetadataDecision(s.Name, "server", s.Name, decision)
		meta.Instructions = text
	}
	if s.ProtocolVersion != "" {
		text, decision := g.scanner.SanitizeText(ctx, "server.protocolVersion", s.ProtocolVersion)
		g.recordMetadataDecision(s.Name, "server", s.Name, decision)
		meta.ProtocolVersion = text
	}
	if s.ServerInfo != nil {
		info, decision := g.scanner.SanitizeImplementation(ctx, s.ServerInfo)
		g.recordMetadataDecision(s.Name, "server", s.ServerInfo.Name, decision)
		if !decision.Blocked() {
			meta.ServerInfo = info
		}
	}
	if s.Error != "" {
		text, decision := g.scanner.SanitizeText(ctx, "server.error", s.Error)
		g.recordMetadataDecision(s.Name, "server", s.Name, decision)
		meta.Error = text
	}
	return meta
}

// SafeServerError returns the scanned server error string for operator-facing
// endpoints such as health. Missing metadata yields a safe placeholder rather
// than the raw snapshot value.
func (g *Gateway) SafeServerError(name string) string {
	return g.safeServerMeta(name).Error
}

func (g *Gateway) safeServerMeta(name string) safeServerMeta {
	g.metaMu.RLock()
	defer g.metaMu.RUnlock()
	if meta, ok := g.serverMeta[name]; ok {
		return meta
	}
	return safeServerMeta{
		Instructions:    mcpguard.Placeholder,
		ProtocolVersion: mcpguard.Placeholder,
		Error:           mcpguard.Placeholder,
	}
}

func (g *Gateway) recordMetadataDecision(server, kind, identifier string, decision security.Decision) {
	if g.metrics != nil {
		g.metrics.ObserveHistogram("outpost_security_scan_duration_seconds",
			"Latency of Outpost security scans in seconds.",
			telemetry.Labels{"policy": security.PolicyPromptInjection, "phase": "metadata"},
			decision.Duration.Seconds())
	}
	if g.metrics != nil {
		outcome := string(decision.Action)
		if outcome == "" {
			outcome = "unknown"
		}
		g.metrics.IncCounter("outpost_security_metadata_scans_total",
			"Metadata items inspected by Outpost security policies.",
			telemetry.Labels{
				"policy":  security.PolicyPromptInjection,
				"kind":    kind,
				"outcome": outcome,
			})
		for _, finding := range decision.Findings {
			g.metrics.IncCounter("outpost_security_findings_total",
				"Security findings recorded by Outpost.",
				telemetry.Labels{
					"policy":   security.PolicyPromptInjection,
					"category": finding.Category,
				})
		}
	}
	if decision.Action == "" || decision.Action == security.ActionAllow {
		return
	}

	finding, hasFinding := decision.HighestFinding()
	item := logIdentifier(identifier, decision.Blocked())
	fields := []any{
		"server", server,
		"kind", kind,
		"item", item,
		"action", string(decision.Action),
		"scanned", decision.Scanned,
	}
	if hasFinding {
		fields = append(fields,
			"category", finding.Category,
			"path", finding.Path,
			"detector", finding.Detector,
			"label", finding.Label,
			"score", finding.Score,
			"hash", finding.Hash,
		)
	}
	if decision.Error != "" {
		fields = append(fields, "error", decision.Error)
	}
	if g.log != nil {
		g.log.Warn("security policy handled metadata", fields...)
	}
	if g.bus != nil {
		data := map[string]any{
			"phase":       "metadata",
			"policy":      security.PolicyPromptInjection,
			"action":      string(decision.Action),
			"server":      server,
			"kind":        kind,
			"item":        item,
			"scanned":     decision.Scanned,
			"duration_ms": decision.Duration.Milliseconds(),
		}
		if hasFinding {
			data["category"] = finding.Category
			data["path"] = finding.Path
			data["detector"] = finding.Detector
			data["label"] = finding.Label
			data["score"] = finding.Score
			data["hash"] = finding.Hash
		}
		if decision.Error != "" {
			data["error"] = decision.Error
		}
		g.bus.Publish(telemetry.EventSecurityFinding, data)
	}
}

// logIdentifier keeps well-formed protocol identifiers readable while
// hashing arbitrary names/URIs. This prevents flagged metadata from being
// copied verbatim into logs and live events.
func logIdentifier(value string, redact bool) string {
	if !redact && validExposedName(value) {
		return value
	}
	return "sha256:" + security.HashText(value)[:12]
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

func (g *Gateway) handleTool(v *principalView, ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if req.Params == nil {
		return toolErrorf("outpost: tool call params are required")
	}
	route, ok := g.router.ResolveTool(req.Params.Name)
	if !ok || !g.authorizer.Allowed(v.subject, config.AuthorizationKindTool, route.Server, req.Params.Name) {
		return unknownToolResult()
	}
	ev, err := g.begin(v.subject, ctx, req, "tools/call", route.Server, route.Original, req.Params, false)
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
	if ev.Decision.Blocked() {
		return toolErrorf("outpost: result blocked by security policy")
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (g *Gateway) handlePrompt(v *principalView, ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	if req.Params == nil {
		return nil, fmt.Errorf("outpost: prompt params are required")
	}
	route, ok := g.router.ResolvePrompt(req.Params.Name)
	if !ok || !g.authorizer.Allowed(v.subject, config.AuthorizationKindPrompt, route.Server, req.Params.Name) {
		return nil, errUnknownPrompt
	}
	ev, err := g.begin(v.subject, ctx, req, "prompts/get", route.Server, route.Original, req.Params, false)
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
	if ev.Decision.Blocked() {
		return nil, errResultBlocked
	}
	return res, err
}

func (g *Gateway) handleResource(v *principalView, ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	if req.Params == nil {
		return nil, fmt.Errorf("outpost: resource params are required")
	}
	route, ok := g.router.ResolveResource(req.Params.URI)
	if !ok || !g.authorizer.Allowed(v.subject, route.Kind, route.Server, req.Params.URI) {
		return nil, errUnknownResource
	}
	ev, err := g.begin(v.subject, ctx, req, "resources/read", route.Server, route.Original, req.Params, false)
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
	if ev.Decision.Blocked() {
		return nil, errResultBlocked
	}
	return res, err
}

func (g *Gateway) handleComplete(v *principalView, ctx context.Context, req *mcp.CompleteRequest) (*mcp.CompleteResult, error) {
	if req.Params == nil || req.Params.Ref == nil {
		return nil, fmt.Errorf("outpost: completion reference is required")
	}
	params := *req.Params
	ref := *req.Params.Ref
	requested := ref.Name
	if ref.Type == "ref/resource" {
		requested = ref.URI
	}

	var route router.Route
	var ok bool
	exactTemplate := false
	switch ref.Type {
	case "ref/prompt":
		route, ok = g.router.ResolvePrompt(ref.Name)
		if ok {
			ref.Name = route.Original
		}
	case "ref/resource":
		route, ok = g.router.ResolveResourceTemplate(ref.URI)
		exactTemplate = ok
		if !ok {
			route, ok = g.router.ResolveResource(ref.URI)
		}
		if ok {
			ref.URI = route.Original
		}
	default:
		return nil, fmt.Errorf("outpost: unsupported completion reference type")
	}
	if ok {
		switch route.Kind {
		case router.KindPrompt:
			ok = v.registered(route.Kind, g.router.ExposePrompt(route.Server, route.Original))
		case router.KindResource:
			ok = v.registered(route.Kind, g.router.ExposeResource(route.Server, route.Original))
		case router.KindTemplate:
			// A concrete URI matched by a template does not carry the
			// template string in Route. The template was validated before
			// registration, so an exact match is enough to verify the
			// registered key; concrete matches are already covered by the
			// same template registration.
			if exactTemplate {
				ok = v.registered(route.Kind, g.router.ExposeResource(route.Server, route.Original))
			}
		default:
			ok = false
		}
	}
	if !ok || !g.authorizer.Allowed(v.subject, route.Kind, route.Server, requested) {
		return nil, fmt.Errorf("outpost: unknown completion reference")
	}
	params.Ref = &ref

	ev, err := g.begin(v.subject, ctx, req, "completion/complete", route.Server, route.Original, &params, false)
	if err != nil {
		return nil, fmt.Errorf("outpost: request blocked: %w", err)
	}
	res, err := g.mgr.Complete(ctx, route.Server, &params)
	g.finish(ctx, ev, res, err)
	if ev.Decision.Blocked() {
		return nil, errResultBlocked
	}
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
func (g *Gateway) begin(subject authorization.Subject, ctx context.Context, req mcp.Request, method, server, tool string, payload any, internal bool) (*interceptor.Event, error) {
	ev := g.newEvent(subject, req, method, server, tool, payload)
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

// errResultBlocked is returned for prompt, resource and completion results
// refused by a security interceptor.
var errResultBlocked = errors.New("outpost: result blocked by security policy")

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
		"agent_kind":  ev.AgentKind,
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
	if ev.Decision.Action != "" {
		data["security_action"] = string(ev.Decision.Action)
		data["security_policy"] = ev.Decision.Policy
		if finding, ok := ev.Decision.HighestFinding(); ok {
			data["security_category"] = finding.Category
			data["security_path"] = finding.Path
			data["security_score"] = finding.Score
			data["security_hash"] = finding.Hash
		}
	}
	if ev.Authorization != nil {
		data["authorization_decision"] = ev.Authorization.Decision
		data["authorization_source"] = ev.Authorization.Source
		data["authorization_kind"] = ev.Authorization.Kind
	}
	g.bus.Publish(telemetry.EventToolCall, data)
}

func (g *Gateway) newEvent(subject authorization.Subject, req mcp.Request, method, server, tool string, payload any) *interceptor.Event {
	ev := &interceptor.Event{
		Phase:     interceptor.PhaseClientRequest,
		Time:      time.Now().UTC(),
		Agent:     subject.Name,
		AgentKind: subject.Kind,
		Server:    server,
		Method:    method,
		Tool:      tool,
		Payload:   payload,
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
	return ev
}

func (g *Gateway) isBuiltin(name string) bool {
	_, ok := builtinNames[name]
	return ok
}

var (
	errUnknownPrompt   = &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown prompt"}
	errUnknownResource = &jsonrpc.Error{Code: mcp.CodeResourceNotFound, Message: "unknown resource"}
)

func unknownToolResult() (*mcp.CallToolResult, error) {
	return toolErrorf("outpost: unknown tool")
}

// rejectUnknown catches identifiers that the SDK would otherwise echo in its
// own "not found" errors. The SDK resolves features before invoking Gateway
// handlers, so unknown names never reach the normal request scanner. This
// middleware returns a generic protocol error for them instead. Errors from
// the wrapped handler are checked again to close the refresh race between this
// lookup and the SDK's own feature lookup.
func (g *Gateway) rejectUnknown(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch r := req.(type) {
		case *mcp.CallToolRequest:
			if r.Params != nil && !g.isBuiltin(r.Params.Name) {
				if _, ok := g.router.ResolveTool(r.Params.Name); !ok {
					return unknownToolResult()
				}
			}
		case *mcp.GetPromptRequest:
			if r.Params != nil {
				if _, ok := g.router.ResolvePrompt(r.Params.Name); !ok {
					return nil, errUnknownPrompt
				}
			}
		case *mcp.ReadResourceRequest:
			if r.Params != nil {
				if _, ok := g.router.ResolveResource(r.Params.URI); !ok {
					return nil, errUnknownResource
				}
			}
		}

		res, err := next(ctx, method, req)
		if err == nil {
			return res, nil
		}
		var rpcErr *jsonrpc.Error
		if !errors.As(err, &rpcErr) {
			return res, err
		}
		switch {
		case rpcErr.Code == jsonrpc.CodeInvalidParams && strings.HasPrefix(rpcErr.Message, "unknown tool"):
			return unknownToolResult()
		case rpcErr.Code == jsonrpc.CodeInvalidParams && strings.HasPrefix(rpcErr.Message, "unknown prompt"):
			return nil, errUnknownPrompt
		case rpcErr.Code == mcp.CodeResourceNotFound && rpcErr.Message == "Resource not found":
			return nil, errUnknownResource
		default:
			return res, err
		}
	}
}

// addTool registers a tool and turns the SDK's validation panics into a skip.
// AddTool validates the schema and header annotations before mutating the
// server, so recovering here cannot leave the SDK's registry locked or
// half-updated.
func (g *Gateway) addTool(v *principalView, tool *mcp.Tool) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			g.log.Warn("skipping tool rejected by MCP SDK", "tool", tool.Name, "error", fmt.Sprint(r))
			ok = false
		}
	}()
	v.server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return g.handleTool(v, ctx, req)
	})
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
		c.CacheScope = "private"
	case *mcp.DiscoverRequest:
		c.TTLMs = cacheTTLDiscover
		c.CacheScope = "private"
	default:
		// resources/read and anything else: no caching hint.
	}
}

// sortedSnapshots is a helper for deterministic status output.
func sortedSnapshots(snaps []upstream.Snapshot) []upstream.Snapshot {
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Name < snaps[j].Name })
	return snaps
}
