package gateway

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Names of Outpost's own discovery tools.
const (
	ToolListServers = "outpost_list_servers"
	ToolServerInfo  = "outpost_server_info"
	ToolRefresh     = "outpost_refresh"
)

var builtinNames = map[string]bool{
	ToolListServers: true,
	ToolServerInfo:  true,
	ToolRefresh:     true,
}

func (g *Gateway) registerBuiltins(v *principalView) {
	v.server.AddTool(&mcp.Tool{
		Name:        ToolListServers,
		Description: "List the MCP servers Outpost is bridging, with their status and feature counts.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, g.wrapBuiltin(v, ToolListServers, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		type serverSummary struct {
			Name            string `json:"name"`
			Enabled         bool   `json:"enabled"`
			Status          string `json:"status"`
			Transport       string `json:"transport"`
			ProtocolVersion string `json:"protocolVersion,omitempty"`
			ServerName      string `json:"serverName,omitempty"`
			ServerVersion   string `json:"serverVersion,omitempty"`
			Tools           int    `json:"tools"`
			Prompts         int    `json:"prompts"`
			Resources       int    `json:"resources"`
			ResourceTmpl    int    `json:"resourceTemplates"`
			Error           string `json:"error,omitempty"`
			CapabilityState string `json:"capabilityStatus,omitempty"`
			CapabilityMode  string `json:"capabilityMode,omitempty"`
			Pending         int    `json:"capabilityPending,omitempty"`
			Removed         int    `json:"capabilityRemoved,omitempty"`
		}
		snaps := sortedSnapshots(g.mgr.Snapshot())
		out := make([]serverSummary, 0, len(snaps))
		for _, s := range snaps {
			tools, prompts, resources, templates := g.exposedFeatures(v, s)
			serverAllowed := g.authorizer.Allowed(v.subject, config.AuthorizationKindServer, s.Name, "")
			if len(tools)+len(prompts)+len(resources)+len(templates) == 0 && !serverAllowed {
				continue
			}
			sum := serverSummary{
				Name:         s.Name,
				Enabled:      s.Enabled,
				Status:       string(s.Status),
				Transport:    s.Transport,
				Tools:        len(tools),
				Prompts:      len(prompts),
				Resources:    len(resources),
				ResourceTmpl: len(templates),
			}
			if serverAllowed {
				safe := g.safeServerMeta(s.Name)
				sum.ProtocolVersion = safe.ProtocolVersion
				sum.Error = safe.Error
				if safe.ServerInfo != nil {
					sum.ServerName = safe.ServerInfo.Name
					sum.ServerVersion = safe.ServerInfo.Version
				}
				// Capability integrity state is server-level metadata and can
				// otherwise reveal counts for capabilities the principal
				// cannot see.
				if state, ok := g.CapabilityState(s.Name); ok {
					sum.CapabilityState = state.Status
					sum.CapabilityMode = state.Mode
					sum.Pending = state.Pending
					sum.Removed = state.Removed
				}
			}
			out = append(out, sum)
		}
		return jsonResult(map[string]any{"servers": out})
	}))

	v.server.AddTool(&mcp.Tool{
		Name:        ToolServerInfo,
		Description: "Show details for one bridged MCP server, including the tool, prompt and resource names exposed to agents.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"server": map[string]any{"type": "string", "description": "The upstream server name."},
			},
			"required": []any{"server"},
		},
	}, g.wrapBuiltin(v, ToolServerInfo, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			Server string `json:"server"`
		}
		if err := unmarshalArgs(req.Params.Arguments, &args); err != nil {
			g.log.Debug("invalid builtin arguments", "tool", ToolServerInfo, "error", err)
			return toolErrorf("outpost: invalid arguments")
		}
		if args.Server == "" {
			return toolErrorf("outpost: 'server' is required")
		}
		snap, ok := g.mgr.Server(args.Server)
		if !ok {
			return toolErrorf("outpost: unknown server")
		}
		tools, prompts, resources, templates := g.exposedFeatures(v, snap)
		serverAllowed := g.authorizer.Allowed(v.subject, config.AuthorizationKindServer, snap.Name, "")
		if len(tools)+len(prompts)+len(resources)+len(templates) == 0 && !serverAllowed {
			return toolErrorf("outpost: unknown server")
		}
		info := map[string]any{
			"name":              snap.Name,
			"enabled":           snap.Enabled,
			"status":            string(snap.Status),
			"transport":         snap.Transport,
			"tools":             tools,
			"prompts":           prompts,
			"resources":         resources,
			"resourceTemplates": templates,
		}
		if serverAllowed {
			safe := g.safeServerMeta(snap.Name)
			info["protocolVersion"] = safe.ProtocolVersion
			info["instructions"] = safe.Instructions
			info["error"] = safe.Error
			if safe.ServerInfo != nil {
				info["server"] = safe.ServerInfo
			}
			// As in outpost_list_servers, hide aggregate integrity counts
			// unless the principal may see server-level metadata.
			if state, ok := g.CapabilityState(snap.Name); ok {
				info["capabilityStatus"] = state.Status
				info["capabilityMode"] = state.Mode
				info["capabilityPending"] = state.Pending
				info["capabilityRemoved"] = state.Removed
			}
		}
		return jsonResult(info)
	}))

	if !v.allowRefresh {
		return
	}
	v.server.AddTool(&mcp.Tool{
		Name:        ToolRefresh,
		Description: "Force Outpost to re-discover the tools, prompts and resources of one or all servers.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"server": map[string]any{"type": "string", "description": "Optional server name; omit to refresh all."},
			},
		},
	}, g.wrapBuiltin(v, ToolRefresh, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			Server string `json:"server"`
		}
		if len(req.Params.Arguments) > 0 {
			if err := unmarshalArgs(req.Params.Arguments, &args); err != nil {
				g.log.Debug("invalid builtin arguments", "tool", ToolRefresh, "error", err)
				return toolErrorf("outpost: invalid arguments")
			}
		}
		target := "visible servers"
		if args.Server != "" {
			snap, ok := g.mgr.Server(args.Server)
			if !ok || !g.serverVisible(v, snap) {
				return toolErrorf("outpost: unknown server")
			}
			if err := g.mgr.RefreshNow(ctx, snap.Name); err != nil {
				g.log.Warn("refreshing upstream registry", "server", snap.Name, "error", err)
				return toolErrorf("outpost: refresh failed")
			}
			target = snap.Name
		} else {
			refreshed := 0
			for _, snap := range g.mgr.Snapshot() {
				// A no-argument refresh is best-effort across the view. Skip
				// servers that are not currently ready so one stopped upstream
				// cannot fail the whole batch; a named refresh can still target
				// a visible server to attempt recovery.
				if !snap.Enabled || snap.Status != upstream.StatusReady || !g.serverVisible(v, snap) {
					continue
				}
				if err := g.mgr.RefreshNow(ctx, snap.Name); err != nil {
					g.log.Warn("refreshing upstream registry", "server", snap.Name, "error", err)
					return toolErrorf("outpost: refresh failed")
				}
				refreshed++
			}
			if refreshed == 0 {
				target = "no visible servers"
			}
		}
		return jsonResult(map[string]any{"refreshed": target})
	}))
}

// wrapBuiltin runs Outpost's own tools through the same interceptor chain as
// forwarded tools so they use the same audit, metrics and prompt-injection
// inspection. Refresh authorization is enforced by the request middleware.
func (g *Gateway) wrapBuiltin(v *principalView, tool string, fn mcp.ToolHandler) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ev, err := g.begin(v.subject, ctx, req, "tools/call", config.AuthorizationServerOutpost, tool, req.Params, true)
		if err != nil {
			return toolErrorf("outpost: request blocked: %v", err)
		}
		res, err := fn(ctx, req)
		g.finish(ctx, ev, res, err)
		if ev.Decision.Blocked() {
			return toolErrorf("outpost: result blocked by security policy")
		}
		return res, err
	}
}

func jsonResult(v any) (*mcp.CallToolResult, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolErrorf("outpost: encoding result: %v", err)
	}
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(b)}},
		StructuredContent: v,
	}, nil
}

func unmarshalArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return fmt.Errorf("missing arguments")
	}
	return json.Unmarshal(raw, v)
}

// serverVisible reports whether the principal may know that a server exists.
// A server is visible when its metadata is granted or any of its capabilities
// is registered on the principal's view.
func (g *Gateway) serverVisible(v *principalView, s upstream.Snapshot) bool {
	if g.authorizer.Allowed(v.subject, config.AuthorizationKindServer, s.Name, "") {
		return true
	}
	tools, prompts, resources, templates := g.exposedFeatures(v, s)
	return len(tools)+len(prompts)+len(resources)+len(templates) > 0
}

// exposedFeatures returns only the feature names that were successfully
// registered on the agent-facing MCP server. Snapshots may contain items that
// were skipped (invalid names, collisions, malformed schemas), so counting the
// raw snapshot would tell agents about tools that do not exist.
func (g *Gateway) exposedFeatures(v *principalView, s upstream.Snapshot) (tools, prompts, resources, templates []string) {
	if s.Status != upstream.StatusReady {
		return nil, nil, nil, nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	for _, t := range s.Tools {
		if t == nil {
			continue
		}
		name := g.router.ExposeTool(s.Name, t.Name)
		if _, ok := v.registeredTools[name]; ok {
			tools = append(tools, name)
		}
	}
	for _, p := range s.Prompts {
		if p == nil {
			continue
		}
		name := g.router.ExposePrompt(s.Name, p.Name)
		if _, ok := v.registeredPrompts[name]; ok {
			prompts = append(prompts, name)
		}
	}
	for _, r := range s.Resources {
		if r == nil {
			continue
		}
		uri := g.router.ExposeResource(s.Name, r.URI)
		if _, ok := v.registeredResources[uri]; ok {
			resources = append(resources, uri)
		}
	}
	for _, t := range s.ResourceTemplates {
		if t == nil {
			continue
		}
		uri := g.router.ExposeResource(s.Name, t.URITemplate)
		if _, ok := v.registeredTemplates[uri]; ok {
			templates = append(templates, uri)
		}
	}
	return tools, prompts, resources, templates
}
