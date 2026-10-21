package mcpguard

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/ADPer0705/outpost/internal/security"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// metaField is one text-bearing metadata location. soft fields can be replaced
// with Placeholder; hard fields are structural and cause quarantine.
type metaField struct {
	path string
	text string
	soft bool
	set  func(string)
}

func (s *Scanner) sanitizeMetadata(ctx context.Context, fields []metaField, kind string) security.Decision {
	report, byPath, err := s.inspectFields(ctx, fields)
	decision := security.Decision{
		Policy:   security.PolicyPromptInjection,
		Scanned:  report.Scanned,
		Duration: report.Duration,
		Findings: report.Findings,
	}
	if err != nil {
		decision.Action = security.ActionQuarantine
		decision.Reason = kind + " quarantined: security inspection unavailable"
		decision.Error = security.SanitizeDiagnostic(err.Error())
		return decision
	}
	if !report.Blocked() {
		decision.Action = security.ActionAllow
		return decision
	}
	hard := false
	sanitized := false
	for _, finding := range report.Findings {
		path := stripChunkSuffix(finding.Path)
		field, ok := byPath[path]
		if !ok || !field.soft || field.set == nil {
			hard = true
			continue
		}
		field.set(Placeholder)
		sanitized = true
	}
	if hard {
		decision.Action = security.ActionQuarantine
		decision.Reason = kind + " quarantined by security policy"
		return decision
	}
	if sanitized {
		decision.Action = security.ActionSanitize
		decision.Reason = kind + " sanitized by security policy"
		return decision
	}
	// A finding without a matching field means the extraction and scan views
	// disagree. Refuse the item rather than expose unscanned metadata.
	decision.Action = security.ActionQuarantine
	decision.Reason = kind + " quarantined by security policy"
	return decision
}

func stripChunkSuffix(path string) string {
	if i := strings.Index(path, "#chunk-"); i >= 0 {
		return path[:i]
	}
	return path
}

// SanitizeTool inspects one tool definition. The returned tool is a deep copy;
// the caller must not register it when the decision quarantines it.
func (s *Scanner) SanitizeTool(ctx context.Context, t *mcp.Tool) (*mcp.Tool, security.Decision) {
	if t == nil {
		return nil, security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	cp, err := cloneTool(t)
	if err != nil {
		return nil, security.Decision{
			Action: security.ActionQuarantine,
			Policy: security.PolicyPromptInjection,
			Reason: "tool quarantined: metadata is not serializable",
			Error:  security.SanitizeDiagnostic(err.Error()),
		}
	}
	return cp, s.sanitizeMetadata(ctx, toolFields(cp), "tool")
}

// SanitizePrompt inspects one prompt definition.
func (s *Scanner) SanitizePrompt(ctx context.Context, p *mcp.Prompt) (*mcp.Prompt, security.Decision) {
	if p == nil {
		return nil, security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	cp, err := clonePrompt(p)
	if err != nil {
		return nil, security.Decision{
			Action: security.ActionQuarantine,
			Policy: security.PolicyPromptInjection,
			Reason: "prompt quarantined: metadata is not serializable",
			Error:  security.SanitizeDiagnostic(err.Error()),
		}
	}
	return cp, s.sanitizeMetadata(ctx, promptFields(cp), "prompt")
}

// SanitizeResource inspects one resource definition.
func (s *Scanner) SanitizeResource(ctx context.Context, r *mcp.Resource) (*mcp.Resource, security.Decision) {
	if r == nil {
		return nil, security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	cp, err := cloneResource(r)
	if err != nil {
		return nil, security.Decision{
			Action: security.ActionQuarantine,
			Policy: security.PolicyPromptInjection,
			Reason: "resource quarantined: metadata is not serializable",
			Error:  security.SanitizeDiagnostic(err.Error()),
		}
	}
	return cp, s.sanitizeMetadata(ctx, resourceFields(cp), "resource")
}

// SanitizeResourceTemplate inspects one resource-template definition.
func (s *Scanner) SanitizeResourceTemplate(ctx context.Context, t *mcp.ResourceTemplate) (*mcp.ResourceTemplate, security.Decision) {
	if t == nil {
		return nil, security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	cp, err := cloneResourceTemplate(t)
	if err != nil {
		return nil, security.Decision{
			Action: security.ActionQuarantine,
			Policy: security.PolicyPromptInjection,
			Reason: "resource template quarantined: metadata is not serializable",
			Error:  security.SanitizeDiagnostic(err.Error()),
		}
	}
	return cp, s.sanitizeMetadata(ctx, resourceTemplateFields(cp), "resource template")
}

// SanitizeImplementation inspects the server implementation metadata returned
// by an upstream. The copy is safe to expose through discovery tools.
func (s *Scanner) SanitizeImplementation(ctx context.Context, impl *mcp.Implementation) (*mcp.Implementation, security.Decision) {
	if impl == nil {
		return nil, security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	cp := *impl
	cp.Icons = cloneIcons(impl.Icons)
	return &cp, s.sanitizeMetadata(ctx, implementationFields(&cp), "server metadata")
}

// SanitizeText inspects a free-standing metadata string such as upstream
// instructions or an error message. The returned string is always safe to
// expose; a quarantine decision replaces it with Placeholder.
func (s *Scanner) SanitizeText(ctx context.Context, path, text string) (string, security.Decision) {
	if text == "" {
		return "", security.Decision{Action: security.ActionAllow, Policy: security.PolicyPromptInjection}
	}
	field := metaField{path: path, text: text, soft: true, set: func(v string) { text = v }}
	decision := s.sanitizeMetadata(ctx, []metaField{field}, "metadata")
	if decision.Action == security.ActionQuarantine {
		return Placeholder, decision
	}
	return text, decision
}

func toolFields(t *mcp.Tool) []metaField {
	fields := []metaField{
		{path: "tool.name", text: t.Name},
		{path: "tool.description", text: t.Description, soft: true, set: func(v string) { t.Description = v }},
		{path: "tool.title", text: t.Title, soft: true, set: func(v string) { t.Title = v }},
	}
	if t.Annotations != nil {
		fields = append(fields, metaField{
			path: "tool.annotations.title", text: t.Annotations.Title, soft: true,
			set: func(v string) { t.Annotations.Title = v },
		})
	}
	fields = append(fields, schemaFields(t.InputSchema, "tool.inputSchema")...)
	fields = append(fields, schemaFields(t.OutputSchema, "tool.outputSchema")...)
	fields = append(fields, metaFields(t.Meta, "tool._meta")...)
	fields = append(fields, iconFields(t.Icons, "tool.icons", func() { t.Icons = nil })...)
	return fields
}

func promptFields(p *mcp.Prompt) []metaField {
	fields := []metaField{
		{path: "prompt.name", text: p.Name},
		{path: "prompt.description", text: p.Description, soft: true, set: func(v string) { p.Description = v }},
		{path: "prompt.title", text: p.Title, soft: true, set: func(v string) { p.Title = v }},
	}
	for i, arg := range p.Arguments {
		if arg == nil {
			continue
		}
		prefix := "prompt.arguments[" + strconv.Itoa(i) + "]"
		fields = append(fields,
			metaField{path: prefix + ".name", text: arg.Name},
			metaField{path: prefix + ".description", text: arg.Description, soft: true, set: func(v string) { arg.Description = v }},
			metaField{path: prefix + ".title", text: arg.Title, soft: true, set: func(v string) { arg.Title = v }},
		)
	}
	fields = append(fields, metaFields(p.Meta, "prompt._meta")...)
	fields = append(fields, iconFields(p.Icons, "prompt.icons", func() { p.Icons = nil })...)
	return fields
}

func resourceFields(r *mcp.Resource) []metaField {
	fields := []metaField{
		{path: "resource.uri", text: r.URI},
		{path: "resource.name", text: r.Name},
		{path: "resource.description", text: r.Description, soft: true, set: func(v string) { r.Description = v }},
		{path: "resource.title", text: r.Title, soft: true, set: func(v string) { r.Title = v }},
		{path: "resource.mimeType", text: r.MIMEType},
	}
	fields = append(fields, annotationFields(r.Annotations, "resource.annotations")...)
	fields = append(fields, metaFields(r.Meta, "resource._meta")...)
	fields = append(fields, iconFields(r.Icons, "resource.icons", func() { r.Icons = nil })...)
	return fields
}

func resourceTemplateFields(t *mcp.ResourceTemplate) []metaField {
	fields := []metaField{
		{path: "resourceTemplate.uriTemplate", text: t.URITemplate},
		{path: "resourceTemplate.name", text: t.Name},
		{path: "resourceTemplate.description", text: t.Description, soft: true, set: func(v string) { t.Description = v }},
		{path: "resourceTemplate.title", text: t.Title, soft: true, set: func(v string) { t.Title = v }},
		{path: "resourceTemplate.mimeType", text: t.MIMEType},
	}
	fields = append(fields, annotationFields(t.Annotations, "resourceTemplate.annotations")...)
	fields = append(fields, metaFields(t.Meta, "resourceTemplate._meta")...)
	fields = append(fields, iconFields(t.Icons, "resourceTemplate.icons", func() { t.Icons = nil })...)
	return fields
}

func implementationFields(impl *mcp.Implementation) []metaField {
	fields := []metaField{
		{path: "serverInfo.name", text: impl.Name, soft: true, set: func(v string) { impl.Name = v }},
		{path: "serverInfo.title", text: impl.Title, soft: true, set: func(v string) { impl.Title = v }},
		{path: "serverInfo.description", text: impl.Description, soft: true, set: func(v string) { impl.Description = v }},
		{path: "serverInfo.version", text: impl.Version, soft: true, set: func(v string) { impl.Version = v }},
		{path: "serverInfo.websiteUrl", text: impl.WebsiteURL, soft: true, set: func(v string) { impl.WebsiteURL = v }},
	}
	fields = append(fields, iconFields(impl.Icons, "serverInfo.icons", func() { impl.Icons = nil })...)
	return fields
}

var schemaSoftKeys = map[string]bool{
	"description": true,
	"title":       true,
	"$comment":    true,
}

// schemaFields walks a JSON Schema. String values under descriptive keywords
// are sanitizable; property names, enum/const/default values, $refs and all
// other structural strings quarantine the item when flagged.
func schemaFields(schema any, path string) []metaField {
	if schema == nil {
		return nil
	}
	return schemaValueFields(schema, path, false)
}

func schemaValueFields(v any, path string, soft bool) []metaField {
	switch x := v.(type) {
	case string:
		if x == "" {
			return nil
		}
		return []metaField{{path: path, text: x, soft: soft, set: func(string) {}}}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var fields []metaField
		for i, k := range keys {
			index := strconv.Itoa(i)
			fields = append(fields, metaField{path: path + "{key[" + index + "]}", text: k})
			child := schemaValueFields(x[k], path+"["+index+"]", schemaSoftKeys[k])
			if _, directString := x[k].(string); directString {
				for n := range child {
					if child[n].soft {
						key := k
						child[n].set = func(value string) { x[key] = value }
					}
				}
			}
			fields = append(fields, child...)
		}
		return fields
	case []any:
		var fields []metaField
		for i, value := range x {
			index := i
			child := schemaValueFields(value, path+"["+strconv.Itoa(i)+"]", false)
			if _, directString := value.(string); directString {
				for n := range child {
					if child[n].soft {
						child[n].set = func(value string) { x[index] = value }
					}
				}
			}
			fields = append(fields, child...)
		}
		return fields
	default:
		return nil
	}
}

func metaFields(meta mcp.Meta, path string) []metaField {
	if len(meta) == 0 {
		return nil
	}
	return metaValueFields(map[string]any(meta), path)
}

func metaValueFields(v any, path string) []metaField {
	switch x := v.(type) {
	case string:
		if x == "" {
			return nil
		}
		return []metaField{{path: path, text: x, soft: true, set: func(string) {}}}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var fields []metaField
		for i, k := range keys {
			index := strconv.Itoa(i)
			fields = append(fields, metaField{path: path + "{key[" + index + "]}", text: k})
			child := metaValueFields(x[k], path+"["+index+"]")
			if _, directString := x[k].(string); directString {
				for n := range child {
					if child[n].soft {
						key := k
						child[n].set = func(value string) { x[key] = value }
					}
				}
			}
			fields = append(fields, child...)
		}
		return fields
	case []any:
		var fields []metaField
		for i, value := range x {
			index := i
			child := metaValueFields(value, path+"["+strconv.Itoa(i)+"]")
			if _, directString := value.(string); directString {
				for n := range child {
					if child[n].soft {
						child[n].set = func(value string) { x[index] = value }
					}
				}
			}
			fields = append(fields, child...)
		}
		return fields
	default:
		return nil
	}
}

func annotationFields(annotations *mcp.Annotations, path string) []metaField {
	if annotations == nil {
		return nil
	}
	var fields []metaField
	for i, role := range annotations.Audience {
		idx := i
		fields = append(fields, metaField{
			path: path + ".audience[" + strconv.Itoa(idx) + "]",
			text: string(role),
		})
	}
	fields = append(fields, metaField{
		path: path + ".lastModified", text: annotations.LastModified, soft: true,
		set: func(v string) { annotations.LastModified = v },
	})
	return fields
}

func iconFields(icons []mcp.Icon, path string, drop func()) []metaField {
	if len(icons) == 0 {
		return nil
	}
	var fields []metaField
	for i, icon := range icons {
		prefix := path + "[" + strconv.Itoa(i) + "]"
		fields = append(fields,
			metaField{path: prefix + ".src", text: icon.Source, soft: true, set: func(string) { drop() }},
			metaField{path: prefix + ".mimeType", text: icon.MIMEType, soft: true, set: func(string) { drop() }},
			metaField{path: prefix + ".theme", text: string(icon.Theme), soft: true, set: func(string) { drop() }},
		)
		for j, size := range icon.Sizes {
			fields = append(fields, metaField{
				path: prefix + ".sizes[" + strconv.Itoa(j) + "]", text: size, soft: true, set: func(string) { drop() },
			})
		}
	}
	return fields
}

func cloneTool(t *mcp.Tool) (*mcp.Tool, error) {
	cp := *t
	if t.Annotations != nil {
		ann := *t.Annotations
		cp.Annotations = &ann
	}
	cp.Icons = cloneIcons(t.Icons)
	var err error
	if cp.InputSchema, err = cloneJSONValue(t.InputSchema); err != nil {
		return nil, fmt.Errorf("input schema: %w", err)
	}
	if cp.OutputSchema, err = cloneJSONValue(t.OutputSchema); err != nil {
		return nil, fmt.Errorf("output schema: %w", err)
	}
	if cp.Meta, err = cloneMeta(t.Meta); err != nil {
		return nil, fmt.Errorf("_meta: %w", err)
	}
	return &cp, nil
}

func clonePrompt(p *mcp.Prompt) (*mcp.Prompt, error) {
	cp := *p
	cp.Icons = cloneIcons(p.Icons)
	cp.Arguments = make([]*mcp.PromptArgument, len(p.Arguments))
	for i, arg := range p.Arguments {
		if arg == nil {
			continue
		}
		ac := *arg
		cp.Arguments[i] = &ac
	}
	var err error
	if cp.Meta, err = cloneMeta(p.Meta); err != nil {
		return nil, fmt.Errorf("_meta: %w", err)
	}
	return &cp, nil
}

func cloneResource(r *mcp.Resource) (*mcp.Resource, error) {
	cp := *r
	if r.Annotations != nil {
		ann := *r.Annotations
		cp.Annotations = &ann
	}
	cp.Icons = cloneIcons(r.Icons)
	var err error
	if cp.Meta, err = cloneMeta(r.Meta); err != nil {
		return nil, fmt.Errorf("_meta: %w", err)
	}
	return &cp, nil
}

func cloneResourceTemplate(t *mcp.ResourceTemplate) (*mcp.ResourceTemplate, error) {
	cp := *t
	if t.Annotations != nil {
		ann := *t.Annotations
		cp.Annotations = &ann
	}
	cp.Icons = cloneIcons(t.Icons)
	var err error
	if cp.Meta, err = cloneMeta(t.Meta); err != nil {
		return nil, fmt.Errorf("_meta: %w", err)
	}
	return &cp, nil
}

func cloneIcons(icons []mcp.Icon) []mcp.Icon {
	if icons == nil {
		return nil
	}
	out := make([]mcp.Icon, len(icons))
	for i, icon := range icons {
		out[i] = icon
		out[i].Sizes = append([]string(nil), icon.Sizes...)
	}
	return out
}

func cloneMeta(meta mcp.Meta) (mcp.Meta, error) {
	if meta == nil {
		return nil, nil
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	var out mcp.Meta
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func cloneJSONValue(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}
