package mcpguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/security"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ExtractRequest returns every text-bearing artifact in a client request.
func ExtractRequest(payload any) ([]security.Artifact, error) {
	var artifacts []security.Artifact
	add := func(path, text string) {
		if text != "" {
			artifacts = append(artifacts, security.Artifact{Path: path, Kind: security.KindText, Text: text})
		}
	}
	switch p := payload.(type) {
	case *mcp.CallToolParamsRaw:
		if p == nil {
			return nil, nil
		}
		add("params.name", p.Name)
		if err := appendJSONRaw(&artifacts, p.Arguments, "params.arguments"); err != nil {
			return nil, err
		}
		if err := appendMeta(&artifacts, p.Meta, "params._meta"); err != nil {
			return nil, err
		}
		if err := appendInputResponses(&artifacts, p.InputResponses, "params.inputResponses"); err != nil {
			return nil, err
		}
		add("params.requestState", p.RequestState)
	case *mcp.GetPromptParams:
		if p == nil {
			return nil, nil
		}
		add("params.name", p.Name)
		if err := appendStringMap(&artifacts, p.Arguments, "params.arguments"); err != nil {
			return nil, err
		}
		if err := appendMeta(&artifacts, p.Meta, "params._meta"); err != nil {
			return nil, err
		}
		if err := appendInputResponses(&artifacts, p.InputResponses, "params.inputResponses"); err != nil {
			return nil, err
		}
		add("params.requestState", p.RequestState)
	case *mcp.ReadResourceParams:
		if p == nil {
			return nil, nil
		}
		add("params.uri", p.URI)
		if err := appendMeta(&artifacts, p.Meta, "params._meta"); err != nil {
			return nil, err
		}
		if err := appendInputResponses(&artifacts, p.InputResponses, "params.inputResponses"); err != nil {
			return nil, err
		}
		add("params.requestState", p.RequestState)
	case *mcp.CompleteParams:
		if p == nil {
			return nil, nil
		}
		if p.Ref != nil {
			add("params.ref.type", p.Ref.Type)
			add("params.ref.name", p.Ref.Name)
			add("params.ref.uri", p.Ref.URI)
		}
		add("params.argument.name", p.Argument.Name)
		add("params.argument.value", p.Argument.Value)
		if p.Context != nil {
			if err := appendStringMap(&artifacts, p.Context.Arguments, "params.context.arguments"); err != nil {
				return nil, err
			}
		}
		if err := appendMeta(&artifacts, p.Meta, "params._meta"); err != nil {
			return nil, err
		}
	default:
		if err := appendJSONValue(&artifacts, payload, "params"); err != nil {
			return nil, err
		}
	}
	return artifacts, nil
}

// ExtractResult returns every text, image and unsupported-binary artifact in a
// result payload.
func ExtractResult(payload any) ([]security.Artifact, error) {
	var artifacts []security.Artifact
	switch r := payload.(type) {
	case *mcp.CallToolResult:
		if r == nil {
			return nil, nil
		}
		if err := appendMeta(&artifacts, r.Meta, "result._meta"); err != nil {
			return nil, err
		}
		for i, content := range r.Content {
			if err := appendContent(&artifacts, content, fmt.Sprintf("result.content[%d]", i)); err != nil {
				return nil, err
			}
		}
		if err := appendJSONValue(&artifacts, r.StructuredContent, "result.structuredContent"); err != nil {
			return nil, err
		}
		if err := appendInputRequests(&artifacts, r.InputRequests, "result.inputRequests"); err != nil {
			return nil, err
		}
		addText(&artifacts, "result.requestState", r.RequestState)
	case *mcp.GetPromptResult:
		if r == nil {
			return nil, nil
		}
		if err := appendMeta(&artifacts, r.Meta, "result._meta"); err != nil {
			return nil, err
		}
		addText(&artifacts, "result.description", r.Description)
		for i, message := range r.Messages {
			if message == nil {
				continue
			}
			addText(&artifacts, fmt.Sprintf("result.messages[%d].role", i), string(message.Role))
			if err := appendContent(&artifacts, message.Content, fmt.Sprintf("result.messages[%d].content", i)); err != nil {
				return nil, err
			}
		}
		if err := appendInputRequests(&artifacts, r.InputRequests, "result.inputRequests"); err != nil {
			return nil, err
		}
		addText(&artifacts, "result.requestState", r.RequestState)
	case *mcp.ReadResourceResult:
		if r == nil {
			return nil, nil
		}
		if err := appendMeta(&artifacts, r.Meta, "result._meta"); err != nil {
			return nil, err
		}
		for i, contents := range r.Contents {
			if err := appendResourceContents(&artifacts, contents, fmt.Sprintf("result.contents[%d]", i)); err != nil {
				return nil, err
			}
		}
		if err := appendInputRequests(&artifacts, r.InputRequests, "result.inputRequests"); err != nil {
			return nil, err
		}
		addText(&artifacts, "result.requestState", r.RequestState)
	case *mcp.CompleteResult:
		if r == nil {
			return nil, nil
		}
		if err := appendMeta(&artifacts, r.Meta, "result._meta"); err != nil {
			return nil, err
		}
		for i, value := range r.Completion.Values {
			addText(&artifacts, fmt.Sprintf("result.completion.values[%d]", i), value)
		}
	default:
		if err := appendJSONValue(&artifacts, payload, "result"); err != nil {
			return nil, err
		}
	}
	return artifacts, nil
}

func addText(dst *[]security.Artifact, path, text string) {
	if text == "" {
		return
	}
	*dst = append(*dst, security.Artifact{Path: path, Kind: security.KindText, Text: text})
}

func appendContent(dst *[]security.Artifact, content mcp.Content, path string) error {
	if content == nil {
		return nil
	}
	switch c := content.(type) {
	case *mcp.TextContent:
		if c == nil {
			return nil
		}
		addText(dst, path+".text", c.Text)
		appendAnnotations(dst, c.Annotations, path+".annotations")
		return appendMeta(dst, c.Meta, path+"._meta")
	case *mcp.ImageContent:
		if c == nil {
			return nil
		}
		*dst = append(*dst, imageArtifact(path+".data", c.MIMEType, c.Data))
		appendAnnotations(dst, c.Annotations, path+".annotations")
		return appendMeta(dst, c.Meta, path+"._meta")
	case *mcp.AudioContent:
		if c == nil {
			return nil
		}
		*dst = append(*dst, security.Artifact{Path: path + ".data", Kind: security.KindBinary, MIME: c.MIMEType, Data: c.Data})
		appendAnnotations(dst, c.Annotations, path+".annotations")
		return appendMeta(dst, c.Meta, path+"._meta")
	case *mcp.ResourceLink:
		if c == nil {
			return nil
		}
		addText(dst, path+".uri", c.URI)
		addText(dst, path+".name", c.Name)
		addText(dst, path+".title", c.Title)
		addText(dst, path+".description", c.Description)
		addText(dst, path+".mimeType", c.MIMEType)
		appendIcons(dst, c.Icons, path+".icons")
		appendAnnotations(dst, c.Annotations, path+".annotations")
		return appendMeta(dst, c.Meta, path+"._meta")
	case *mcp.EmbeddedResource:
		if c == nil {
			return nil
		}
		if err := appendResourceContents(dst, c.Resource, path+".resource"); err != nil {
			return err
		}
		appendAnnotations(dst, c.Annotations, path+".annotations")
		return appendMeta(dst, c.Meta, path+"._meta")
	case *mcp.ToolUseContent:
		if c == nil {
			return nil
		}
		addText(dst, path+".id", c.ID)
		addText(dst, path+".name", c.Name)
		if err := appendJSONValue(dst, c.Input, path+".input"); err != nil {
			return err
		}
		return appendMeta(dst, c.Meta, path+"._meta")
	case *mcp.ToolResultContent:
		if c == nil {
			return nil
		}
		addText(dst, path+".toolUseId", c.ToolUseID)
		for i, nested := range c.Content {
			if err := appendContent(dst, nested, fmt.Sprintf("%s.content[%d]", path, i)); err != nil {
				return err
			}
		}
		if err := appendJSONValue(dst, c.StructuredContent, path+".structuredContent"); err != nil {
			return err
		}
		return appendMeta(dst, c.Meta, path+"._meta")
	default:
		return appendJSONValue(dst, content, path)
	}
}

func appendResourceContents(dst *[]security.Artifact, contents *mcp.ResourceContents, path string) error {
	if contents == nil {
		return nil
	}
	addText(dst, path+".uri", contents.URI)
	addText(dst, path+".mimeType", contents.MIMEType)
	if contents.Text != "" {
		addText(dst, path+".text", contents.Text)
	}
	if len(contents.Blob) > 0 {
		*dst = append(*dst, blobArtifact(path+".blob", contents.MIMEType, contents.Blob))
	}
	return appendMeta(dst, contents.Meta, path+"._meta")
}

func appendAnnotations(dst *[]security.Artifact, annotations *mcp.Annotations, path string) {
	if annotations == nil {
		return
	}
	for i, role := range annotations.Audience {
		addText(dst, fmt.Sprintf("%s.audience[%d]", path, i), string(role))
	}
	addText(dst, path+".lastModified", annotations.LastModified)
}

func appendIcons(dst *[]security.Artifact, icons []mcp.Icon, path string) {
	for i, icon := range icons {
		prefix := fmt.Sprintf("%s[%d]", path, i)
		addText(dst, prefix+".src", icon.Source)
		addText(dst, prefix+".mimeType", icon.MIMEType)
		addText(dst, prefix+".theme", string(icon.Theme))
		for j, size := range icon.Sizes {
			addText(dst, fmt.Sprintf("%s.sizes[%d]", prefix, j), size)
		}
	}
}

func appendMeta(dst *[]security.Artifact, meta mcp.Meta, path string) error {
	if len(meta) == 0 {
		return nil
	}
	return appendJSONValue(dst, map[string]any(meta), path)
}

func appendInputResponses(dst *[]security.Artifact, responses mcp.InputResponseMap, path string) error {
	if len(responses) == 0 {
		return nil
	}
	return appendJSONValue(dst, responses, path)
}

func appendInputRequests(dst *[]security.Artifact, requests mcp.InputRequestMap, path string) error {
	if len(requests) == 0 {
		return nil
	}
	keys := make([]string, 0, len(requests))
	for key := range requests {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for i, key := range keys {
		prefix := fmt.Sprintf("%s[%d]", path, i)
		addText(dst, prefix+"{key}", key)
		switch request := requests[key].(type) {
		case *mcp.ElicitParams:
			if request == nil {
				continue
			}
			addText(dst, prefix+".mode", request.Mode)
			addText(dst, prefix+".message", request.Message)
			addText(dst, prefix+".url", request.URL)
			addText(dst, prefix+".elicitationId", request.ElicitationID)
			if err := appendJSONValue(dst, request.RequestedSchema, prefix+".requestedSchema"); err != nil {
				return err
			}
			if err := appendMeta(dst, request.Meta, prefix+"._meta"); err != nil {
				return err
			}
		case *mcp.CreateMessageParams:
			if request == nil {
				continue
			}
			if err := appendCreateMessage(dst, request, prefix); err != nil {
				return err
			}
		case *mcp.CreateMessageWithToolsParams:
			if request == nil {
				continue
			}
			addText(dst, prefix+".includeContext", request.IncludeContext)
			addText(dst, prefix+".systemPrompt", request.SystemPrompt)
			for n, stop := range request.StopSequences {
				addText(dst, fmt.Sprintf("%s.stopSequences[%d]", prefix, n), stop)
			}
			for n, message := range request.Messages {
				if message == nil {
					continue
				}
				addText(dst, fmt.Sprintf("%s.messages[%d].role", prefix, n), string(message.Role))
				for m, content := range message.Content {
					if err := appendContent(dst, content, fmt.Sprintf("%s.messages[%d].content[%d]", prefix, n, m)); err != nil {
						return err
					}
				}
			}
			if err := appendJSONValue(dst, request.Metadata, prefix+".metadata"); err != nil {
				return err
			}
			if err := appendJSONValue(dst, request.ModelPreferences, prefix+".modelPreferences"); err != nil {
				return err
			}
			if err := appendJSONValue(dst, request.Tools, prefix+".tools"); err != nil {
				return err
			}
			if err := appendJSONValue(dst, request.ToolChoice, prefix+".toolChoice"); err != nil {
				return err
			}
			if err := appendMeta(dst, request.Meta, prefix+"._meta"); err != nil {
				return err
			}
		case *mcp.ListRootsParams:
			if request == nil {
				continue
			}
			if err := appendMeta(dst, request.Meta, prefix+"._meta"); err != nil {
				return err
			}
		default:
			if err := appendJSONValue(dst, requests[key], prefix); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendCreateMessage(dst *[]security.Artifact, request *mcp.CreateMessageParams, prefix string) error {
	addText(dst, prefix+".includeContext", request.IncludeContext)
	addText(dst, prefix+".systemPrompt", request.SystemPrompt)
	for i, stop := range request.StopSequences {
		addText(dst, fmt.Sprintf("%s.stopSequences[%d]", prefix, i), stop)
	}
	for i, message := range request.Messages {
		if message == nil {
			continue
		}
		addText(dst, fmt.Sprintf("%s.messages[%d].role", prefix, i), string(message.Role))
		if err := appendContent(dst, message.Content, fmt.Sprintf("%s.messages[%d].content", prefix, i)); err != nil {
			return err
		}
	}
	if err := appendJSONValue(dst, request.Metadata, prefix+".metadata"); err != nil {
		return err
	}
	if err := appendJSONValue(dst, request.ModelPreferences, prefix+".modelPreferences"); err != nil {
		return err
	}
	return appendMeta(dst, request.Meta, prefix+"._meta")
}

func appendStringMap(dst *[]security.Artifact, values map[string]string, path string) error {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for i, key := range keys {
		prefix := fmt.Sprintf("%s[%d]", path, i)
		addText(dst, prefix+"{key}", key)
		addText(dst, prefix, values[key])
	}
	return nil
}

func appendJSONRaw(dst *[]security.Artifact, raw json.RawMessage, path string) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		// Malformed JSON still came from an upstream/client. Scan the raw text
		// rather than silently skipping it; the protocol layer will reject it
		// separately if needed.
		addText(dst, path, string(raw))
		return nil
	}
	return appendJSONValue(dst, value, path)
}

func appendJSONValue(dst *[]security.Artifact, value any, path string) error {
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		addText(dst, path, v)
		return nil
	case bool:
		return nil
	case json.Number:
		return nil
	case float64, float32, int, int64, int32, uint, uint64, uint32:
		return nil
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for i, key := range keys {
			index := strconv.Itoa(i)
			addText(dst, path+"{key["+index+"]}", key)
			if err := appendJSONValue(dst, v[key], path+"["+index+"]"); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for i, item := range v {
			if err := appendJSONValue(dst, item, path+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
		return nil
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("extracting security artifacts from %T: %w", value, err)
		}
		return appendJSONRaw(dst, data, path)
	}
}

func imageArtifact(path, mime string, data []byte) security.Artifact {
	if mime == "" && len(data) > 0 {
		mime = http.DetectContentType(data)
	}
	if isTextMIME(mime) {
		return blobArtifact(path, mime, data)
	}
	return security.Artifact{Path: path, Kind: security.KindImage, MIME: mime, Data: data}
}

func blobArtifact(path, mime string, data []byte) security.Artifact {
	if mime == "" {
		mime = http.DetectContentType(data)
	}
	if isTextMIME(mime) && utf8.Valid(data) {
		return security.Artifact{Path: path, Kind: security.KindText, Text: string(data), MIME: mime}
	}
	if strings.HasPrefix(strings.ToLower(mime), "image/") {
		return security.Artifact{Path: path, Kind: security.KindImage, MIME: mime, Data: data}
	}
	return security.Artifact{Path: path, Kind: security.KindBinary, MIME: mime, Data: data}
}

func isTextMIME(mime string) bool {
	mime = strings.ToLower(strings.TrimSpace(strings.SplitN(mime, ";", 2)[0]))
	if strings.HasPrefix(mime, "text/") {
		return true
	}
	switch mime {
	case "application/json",
		"application/ld+json",
		"application/problem+json",
		"application/xml",
		"application/yaml",
		"application/x-yaml",
		"application/toml",
		"application/javascript",
		"application/x-javascript",
		"application/ecmascript",
		"application/csv",
		"application/sql",
		"application/graphql",
		"application/x-httpd-php",
		"application/x-sh",
		"application/x-www-form-urlencoded",
		"image/svg+xml":
		return true
	}
	return strings.HasSuffix(mime, "+json") || strings.HasSuffix(mime, "+xml") || strings.HasSuffix(mime, "+yaml")
}
