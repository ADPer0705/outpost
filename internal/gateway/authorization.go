package gateway

import (
	"context"
	"fmt"
	"time"

	"github.com/ADPer0705/outpost/internal/authorization"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var errAuthorizationDenied = fmt.Errorf("outpost: authorization denied")

// authorizeRequest is a defense-in-depth gate that runs before the SDK's
// feature lookup. A surface is normally absent from a principal's view, but
// this middleware also audits attempts to reference a globally known item that
// policy denies and returns the same generic error as an unknown item.
func (g *Gateway) authorizeRequest(v *principalView, next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		kind, server, name, known := g.authorizationTarget(req)
		if !known {
			return next(ctx, method, req)
		}
		// The discovery tools are deliberately always available; their own
		// handlers filter what they report.
		if kind == config.AuthorizationKindTool && (name == ToolListServers || name == ToolServerInfo) {
			return next(ctx, method, req)
		}
		decision := g.authorizer.Decide(v.subject, kind, server, name)
		g.observeAuthorization(v, method, kind, server, name, decision)
		if !decision.Allowed {
			g.denyAuthorization(v, req, method, kind, server, name, decision)
			return deniedResult(req)
		}
		return next(ctx, method, req)
	}
}

// authorizationTarget returns the policy kind, server and original item a
// request references. known is false for malformed requests and unknown names;
// those are handled by rejectUnknown so a denied item and an unknown item look
// identical.
func (g *Gateway) authorizationTarget(req mcp.Request) (kind, server, name string, known bool) {
	switch r := req.(type) {
	case *mcp.CallToolRequest:
		if r.Params == nil {
			return "", "", "", false
		}
		switch r.Params.Name {
		case ToolListServers, ToolServerInfo, ToolRefresh:
			return config.AuthorizationKindTool, config.AuthorizationServerOutpost, r.Params.Name, true
		}
		route, ok := g.router.ResolveTool(r.Params.Name)
		if !ok {
			return "", "", "", false
		}
		return config.AuthorizationKindTool, route.Server, r.Params.Name, true
	case *mcp.GetPromptRequest:
		if r.Params == nil {
			return "", "", "", false
		}
		route, ok := g.router.ResolvePrompt(r.Params.Name)
		if !ok {
			return "", "", "", false
		}
		return config.AuthorizationKindPrompt, route.Server, r.Params.Name, true
	case *mcp.ReadResourceRequest:
		if r.Params == nil {
			return "", "", "", false
		}
		route, ok := g.router.ResolveResource(r.Params.URI)
		if !ok {
			return "", "", "", false
		}
		return route.Kind, route.Server, r.Params.URI, true
	case *mcp.CompleteRequest:
		if r.Params == nil || r.Params.Ref == nil {
			return "", "", "", false
		}
		switch r.Params.Ref.Type {
		case "ref/prompt":
			route, ok := g.router.ResolvePrompt(r.Params.Ref.Name)
			if !ok {
				return "", "", "", false
			}
			return config.AuthorizationKindPrompt, route.Server, r.Params.Ref.Name, true
		case "ref/resource":
			route, ok := g.router.ResolveResourceTemplate(r.Params.Ref.URI)
			if !ok {
				route, ok = g.router.ResolveResource(r.Params.Ref.URI)
			}
			if !ok {
				return "", "", "", false
			}
			return route.Kind, route.Server, r.Params.Ref.URI, true
		default:
			return "", "", "", false
		}
	default:
		return "", "", "", false
	}
}

// observeAuthorization records a decision metric. Allowed requests are also
// recorded by the normal interceptor audit; only denials get an extra audit
// record so the trail is not duplicated.
func (g *Gateway) observeAuthorization(v *principalView, method, kind, server, name string, decision authorization.Decision) {
	if g.metrics == nil {
		return
	}
	result := "deny"
	if decision.Allowed {
		result = "allow"
	}
	g.metrics.IncCounter("outpost_authorization_decisions_total",
		"Capability authorization decisions made by Outpost.",
		telemetry.Labels{
			"agent":      v.subject.Name,
			"agent_kind": v.subject.Kind,
			"kind":       kind,
			"server":     server,
			"result":     result,
			"source":     decision.Source,
		})
}

// denyAuthorization records a denied attempt without exposing whether the
// referenced item exists.
func (g *Gateway) denyAuthorization(
	v *principalView,
	req mcp.Request,
	method, kind, server, name string,
	decision authorization.Decision,
) {
	item := logIdentifier(name, false)
	ev := g.newEvent(v.subject, req, method, server, item, nil)
	ev.Phase = interceptor.PhaseBlocked
	ev.OK = false
	ev.Err = errAuthorizationDenied
	ev.Duration = time.Since(ev.Time)
	ev.Authorization = &interceptor.AuthorizationDecision{
		Decision: "deny",
		Source:   decision.Source,
		Kind:     kind,
		Server:   server,
		Item:     item,
	}
	if g.chain != nil {
		g.chain.After(context.Background(), ev)
	}
	if g.log != nil {
		g.log.Warn("authorization denied",
			"agent", v.subject.Name,
			"agent_kind", v.subject.Kind,
			"method", method,
			"server", server,
			"kind", kind,
			"item", item,
			"source", decision.Source)
	}
	if g.bus != nil {
		g.bus.Publish(telemetry.EventAuthorization, map[string]any{
			"agent":      v.subject.Name,
			"agent_kind": v.subject.Kind,
			"method":     method,
			"kind":       kind,
			"server":     server,
			"item":       item,
			"decision":   "deny",
			"source":     decision.Source,
		})
	}
}

func deniedResult(req mcp.Request) (mcp.Result, error) {
	switch req.(type) {
	case *mcp.CallToolRequest:
		return unknownToolResult()
	case *mcp.GetPromptRequest:
		return nil, errUnknownPrompt
	case *mcp.ReadResourceRequest:
		return nil, errUnknownResource
	case *mcp.CompleteRequest:
		return nil, fmt.Errorf("outpost: unknown completion reference")
	default:
		return nil, fmt.Errorf("outpost: request denied")
	}
}
