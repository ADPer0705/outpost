package gateway

import (
	"context"
	"encoding/json"
	"fmt"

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

func (g *Gateway) registerBuiltins() {
	g.server.AddTool(&mcp.Tool{
		Name:        ToolListServers,
		Description: "List the MCP servers Outpost is bridging, with their status and feature counts.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, g.wrapBuiltin(ToolListServers, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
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
			tools, prompts, resources, templates := g.exposedFeatures(s)
			safe := g.safeServerMeta(s.Name)
			sum := serverSummary{
				Name:            s.Name,
				Enabled:         s.Enabled,
				Status:          string(s.Status),
				Transport:       s.Transport,
				ProtocolVersion: safe.ProtocolVersion,
				Tools:           len(tools),
				Prompts:         len(prompts),
				Resources:       len(resources),
				ResourceTmpl:    len(templates),
				Error:           safe.Error,
			}
			if safe.ServerInfo != nil {
				sum.ServerName = safe.ServerInfo.Name
				sum.ServerVersion = safe.ServerInfo.Version
			}
			if state, ok := g.CapabilityState(s.Name); ok {
				sum.CapabilityState = state.Status
				sum.CapabilityMode = state.Mode
				sum.Pending = state.Pending
				sum.Removed = state.Removed
			}
			out = append(out, sum)
		}
		return jsonResult(map[string]any{"servers": out})
	}))

	g.server.AddTool(&mcp.Tool{
		Name:        ToolServerInfo,
		Description: "Show details for one bridged MCP server, including the tool, prompt and resource names exposed to agents.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"server": map[string]any{"type": "string", "description": "The upstream server name."},
			},
			"required": []any{"server"},
		},
	}, g.wrapBuiltin(ToolServerInfo, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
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
		tools, prompts, resources, templates := g.exposedFeatures(snap)
		safe := g.safeServerMeta(snap.Name)
		info := map[string]any{
			"name":              snap.Name,
			"enabled":           snap.Enabled,
			"status":            string(snap.Status),
			"transport":         snap.Transport,
			"protocolVersion":   safe.ProtocolVersion,
			"instructions":      safe.Instructions,
			"tools":             tools,
			"prompts":           prompts,
			"resources":         resources,
			"resourceTemplates": templates,
			"error":             safe.Error,
		}
		if safe.ServerInfo != nil {
			info["server"] = safe.ServerInfo
		}
		if state, ok := g.CapabilityState(snap.Name); ok {
			info["capabilityStatus"] = state.Status
			info["capabilityMode"] = state.Mode
			info["capabilityPending"] = state.Pending
			info["capabilityRemoved"] = state.Removed
		}
		return jsonResult(info)
	}))

	g.server.AddTool(&mcp.Tool{
		Name:        ToolRefresh,
		Description: "Force Outpost to re-discover the tools, prompts and resources of one or all servers.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"server": map[string]any{"type": "string", "description": "Optional server name; omit to refresh all."},
			},
		},
	}, g.wrapBuiltin(ToolRefresh, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var args struct {
			Server string `json:"server"`
		}
		if len(req.Params.Arguments) > 0 {
			if err := unmarshalArgs(req.Params.Arguments, &args); err != nil {
				g.log.Debug("invalid builtin arguments", "tool", ToolRefresh, "error", err)
				return toolErrorf("outpost: invalid arguments")
			}
		}
		target := "all servers"
		if args.Server != "" {
			snap, ok := g.mgr.Server(args.Server)
			if !ok {
				return toolErrorf("outpost: unknown server")
			}
			if err := g.mgr.RefreshNow(ctx, snap.Name); err != nil {
				g.log.Warn("refreshing upstream registry", "server", snap.Name, "error", err)
				return toolErrorf("outpost: refresh failed")
			}
			target = snap.Name
		} else if err := g.mgr.RefreshAllNow(ctx); err != nil {
			g.log.Warn("refreshing all upstream registries", "error", err)
			return toolErrorf("outpost: refresh failed")
		}
		return jsonResult(map[string]any{"refreshed": target})
	}))
}

// wrapBuiltin runs Outpost's own tools through the same interceptor chain as
// forwarded tools so they are subject to policy, audit and metrics.
func (g *Gateway) wrapBuiltin(tool string, fn mcp.ToolHandler) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ev, err := g.begin(ctx, req, "tools/call", "outpost", tool, req.Params, true)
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

// exposedFeatures returns only the feature names that were successfully
// registered on the agent-facing MCP server. Snapshots may contain items that
// were skipped (invalid names, collisions, malformed schemas), so counting the
// raw snapshot would tell agents about tools that do not exist.
func (g *Gateway) exposedFeatures(s upstream.Snapshot) (tools, prompts, resources, templates []string) {
	if s.Status != upstream.StatusReady {
		return nil, nil, nil, nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, t := range s.Tools {
		if t == nil {
			continue
		}
		name := g.router.ExposeTool(s.Name, t.Name)
		if _, ok := g.registeredTools[name]; ok {
			tools = append(tools, name)
		}
	}
	for _, p := range s.Prompts {
		if p == nil {
			continue
		}
		name := g.router.ExposePrompt(s.Name, p.Name)
		if _, ok := g.registeredPrompts[name]; ok {
			prompts = append(prompts, name)
		}
	}
	for _, r := range s.Resources {
		if r == nil {
			continue
		}
		uri := g.router.ExposeResource(s.Name, r.URI)
		if _, ok := g.registeredResources[uri]; ok {
			resources = append(resources, uri)
		}
	}
	for _, t := range s.ResourceTemplates {
		if t == nil {
			continue
		}
		uri := g.router.ExposeResource(s.Name, t.URITemplate)
		if _, ok := g.registeredTemplates[uri]; ok {
			templates = append(templates, uri)
		}
	}
	return tools, prompts, resources, templates
}
