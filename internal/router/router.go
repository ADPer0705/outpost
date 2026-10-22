// Package router maps the names Outpost exposes to agents back to the
// upstream server and original name they came from.
//
// Tools and prompts are exposed as "<server><separator><original>". Because
// server names may themselves contain the separator, resolution is done via a
// table built at refresh time rather than by string splitting.
//
// Resource URIs are exposed under a synthetic "outpost://<server>/" scheme so
// that identically-named resources on different upstreams cannot collide.
// Resource templates are matched against the exposed URI before the original
// URI is recovered.
package router

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/yosida95/uritemplate/v3"
)

// ResourceScheme is the URI scheme used for exposed resources.
const ResourceScheme = "outpost"

// Route kinds. They mirror the authorization policy kinds.
const (
	KindTool     = "tool"
	KindPrompt   = "prompt"
	KindResource = "resource"
	KindTemplate = "template"
)

// Route identifies an upstream item.
type Route struct {
	Server   string
	Original string
	Kind     string
}

type templateRoute struct {
	server string
	re     *regexp.Regexp
}

// Router is a concurrency-safe name mapping.
type Router struct {
	separator string

	mu               sync.RWMutex
	tools            map[string]Route
	prompts          map[string]Route
	resources        map[string]Route // exposed URI -> route
	templates        map[string]Route // exposed template URI -> route
	templateMatchers []templateRoute
}

// New returns an empty router using separator.
func New(separator string) *Router {
	return &Router{
		separator: separator,
		tools:     map[string]Route{},
		prompts:   map[string]Route{},
		resources: map[string]Route{},
		templates: map[string]Route{},
	}
}

// Separator returns the configured namespace separator.
func (r *Router) Separator() string { return r.separator }

// ExposeTool returns the agent-facing name for a tool.
func (r *Router) ExposeTool(server, original string) string {
	return server + r.separator + original
}

// ExposePrompt returns the agent-facing name for a prompt.
func (r *Router) ExposePrompt(server, original string) string {
	return server + r.separator + original
}

// ExposeResource returns the agent-facing URI for a resource or resource
// template. The original URI is embedded verbatim after the server segment.
func (r *Router) ExposeResource(server, original string) string {
	return fmt.Sprintf("%s://%s/%s", ResourceScheme, server, original)
}

// ValidResourceTemplate reports whether template is a valid URI template.
func ValidResourceTemplate(template string) bool {
	_, err := uritemplate.New(template)
	return err == nil
}

// Rebuild replaces the routing table atomically. Invalid resource templates
// are ignored; callers should validate them before registering them with the
// MCP server.
func (r *Router) Rebuild(tools, prompts, resources, templates []Route) {
	tm := make(map[string]Route, len(tools))
	for _, rt := range tools {
		rt.Kind = KindTool
		tm[r.ExposeTool(rt.Server, rt.Original)] = rt
	}
	pm := make(map[string]Route, len(prompts))
	for _, rt := range prompts {
		rt.Kind = KindPrompt
		pm[r.ExposePrompt(rt.Server, rt.Original)] = rt
	}
	rm := make(map[string]Route, len(resources))
	for _, rt := range resources {
		rt.Kind = KindResource
		rm[r.ExposeResource(rt.Server, rt.Original)] = rt
	}
	trm := make(map[string]Route, len(templates))
	tr := make([]templateRoute, 0, len(templates))
	for _, rt := range templates {
		rt.Kind = KindTemplate
		exposed := r.ExposeResource(rt.Server, rt.Original)
		tmpl, err := uritemplate.New(exposed)
		if err != nil {
			continue
		}
		trm[exposed] = rt
		tr = append(tr, templateRoute{server: rt.Server, re: tmpl.Regexp()})
	}
	r.mu.Lock()
	r.tools, r.prompts, r.resources, r.templates, r.templateMatchers = tm, pm, rm, trm, tr
	r.mu.Unlock()
}

// ResolveTool resolves an exposed tool name.
func (r *Router) ResolveTool(name string) (Route, bool) {
	r.mu.RLock()
	rt, ok := r.tools[name]
	r.mu.RUnlock()
	return rt, ok
}

// ResolvePrompt resolves an exposed prompt name.
func (r *Router) ResolvePrompt(name string) (Route, bool) {
	r.mu.RLock()
	rt, ok := r.prompts[name]
	r.mu.RUnlock()
	return rt, ok
}

// ResolveResource resolves an exposed resource URI, an exposed template URI,
// or a concrete URI matched by a registered resource template.
func (r *Router) ResolveResource(uri string) (Route, bool) {
	r.mu.RLock()
	rt, ok := r.resources[uri]
	if !ok {
		rt, ok = r.templates[uri]
	}
	matchers := r.templateMatchers
	r.mu.RUnlock()
	if ok {
		return rt, true
	}
	for _, template := range matchers {
		if !template.re.MatchString(uri) {
			continue
		}
		server, original, ok := SplitResource(uri)
		if !ok || server != template.server {
			continue
		}
		return Route{Server: server, Original: original, Kind: KindTemplate}, true
	}
	return Route{}, false
}

// ResolveResourceTemplate resolves an exposed resource-template URI to its
// original upstream template. Completion requests refer to the template itself,
// not to a concrete resource URI matched by it.
func (r *Router) ResolveResourceTemplate(uri string) (Route, bool) {
	r.mu.RLock()
	rt, ok := r.templates[uri]
	r.mu.RUnlock()
	return rt, ok
}

// SplitResource parses an exposed URI into its server and original URI parts.
func SplitResource(uri string) (server, original string, ok bool) {
	prefix := ResourceScheme + "://"
	if !strings.HasPrefix(uri, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(uri, prefix)
	idx := strings.IndexByte(rest, '/')
	if idx <= 0 {
		return "", "", false
	}
	return rest[:idx], rest[idx+1:], true
}
