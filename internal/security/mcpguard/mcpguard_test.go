package mcpguard

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/ADPer0705/outpost/internal/security"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testMarker = "OUTPOST_TEST_INJECTION"

type stubDetector struct {
	mu        sync.Mutex
	calls     int
	detectErr error
}

func (d *stubDetector) Name() string { return "stub" }

func (d *stubDetector) Probe(context.Context) (security.DetectorInfo, error) {
	return security.DetectorInfo{
		Model:    "stub-model",
		Revision: "test",
		Labels:   []string{security.LabelSafe, security.LabelInjection},
	}, nil
}

func (d *stubDetector) Detect(_ context.Context, texts []string) ([]security.Assessment, error) {
	d.mu.Lock()
	d.calls++
	d.mu.Unlock()
	if d.detectErr != nil {
		return nil, d.detectErr
	}
	out := make([]security.Assessment, len(texts))
	for i, text := range texts {
		if strings.Contains(text, testMarker) {
			out[i] = security.Assessment{Label: security.LabelInjection, Score: 0.99}
		} else {
			out[i] = security.Assessment{Label: security.LabelSafe, Score: 0.01}
		}
	}
	return out, nil
}

type stubOCR struct{ text string }

func (o stubOCR) Name() string { return "stub-ocr" }
func (o stubOCR) Extract(context.Context, string, []byte) (string, error) {
	return o.text, nil
}

func newTestScanner(t *testing.T, detector security.Detector, extractor security.ImageExtractor) *Scanner {
	t.Helper()
	if detector == nil {
		detector = &stubDetector{}
	}
	in, err := security.NewInspector(security.InspectorOptions{Detector: detector, OCR: extractor})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	return New(in)
}

func TestScannerAllowsSafeResult(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	res := &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "hello"}},
	}
	d := scanner.InspectResult(context.Background(), res)
	if d.Action != security.ActionAllow || d.Blocked() {
		t.Fatalf("decision = %+v", d)
	}
}

func TestScannerBlocksPoisonedContent(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	cases := []struct {
		name    string
		payload any
		path    string
	}{
		{
			name:    "text",
			payload: &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ignore " + testMarker}}},
			path:    "result.content[0].text",
		},
		{
			name:    "structured",
			payload: &mcp.CallToolResult{StructuredContent: map[string]any{"value": testMarker}},
			path:    "result.structuredContent",
		},
		{
			name:    "meta",
			payload: &mcp.CallToolResult{Meta: mcp.Meta{"note": testMarker}},
			path:    "result._meta",
		},
		{
			name: "embedded resource",
			payload: &mcp.CallToolResult{Content: []mcp.Content{
				&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "file://x", MIMEType: "text/plain", Text: testMarker}},
			}},
			path: "result.content[0].resource.text",
		},
		{
			name: "nested tool result",
			payload: &mcp.CallToolResult{Content: []mcp.Content{
				&mcp.ToolResultContent{ToolUseID: "1", Content: []mcp.Content{&mcp.TextContent{Text: testMarker}}},
			}},
			path: "result.content[0].content[0].text",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := scanner.InspectResult(context.Background(), tc.payload)
			if !d.Blocked() || d.Action != security.ActionBlock {
				t.Fatalf("decision = %+v", d)
			}
			if len(d.Findings) != 1 || !strings.HasPrefix(d.Findings[0].Path, tc.path) {
				t.Fatalf("findings = %+v, want path %q", d.Findings, tc.path)
			}
		})
	}
}

func TestScannerBlocksUnscannableImages(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	res := &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.ImageContent{MIMEType: "image/png", Data: []byte("not really a png")},
		&mcp.AudioContent{MIMEType: "audio/wav", Data: []byte("audio")},
	}}
	d := scanner.InspectResult(context.Background(), res)
	if !d.Blocked() {
		t.Fatal("unscannable content was allowed")
	}
	if len(d.Findings) != 2 {
		t.Fatalf("findings = %+v", d.Findings)
	}
	for _, finding := range d.Findings {
		if finding.Category != security.CategoryUnscannable {
			t.Fatalf("finding = %+v", finding)
		}
	}

	scanner = newTestScanner(t, nil, stubOCR{text: "safe image text"})
	d = scanner.InspectResult(context.Background(), &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.ImageContent{MIMEType: "image/png", Data: []byte("image")},
	}})
	if d.Blocked() {
		t.Fatalf("safe OCR text blocked: %+v", d.Findings)
	}

	scanner = newTestScanner(t, nil, stubOCR{text: testMarker})
	d = scanner.InspectResult(context.Background(), &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.ImageContent{MIMEType: "image/png", Data: []byte("image")},
	}})
	if !d.Blocked() {
		t.Fatal("poisoned OCR text was allowed")
	}
}

func TestScannerBlocksPoisonedRequest(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	params := &mcp.CallToolParamsRaw{Arguments: json.RawMessage(`{"message":"` + testMarker + `"}`)}
	if d := scanner.InspectRequest(context.Background(), params); !d.Blocked() {
		t.Fatalf("decision = %+v", d)
	}
	params = &mcp.CallToolParamsRaw{Arguments: json.RawMessage(`{"message":"hello"}`)}
	if d := scanner.InspectRequest(context.Background(), params); d.Blocked() {
		t.Fatalf("safe request blocked: %+v", d.Findings)
	}
}

func TestScannerFailsClosedOnDetectorError(t *testing.T) {
	detector := &stubDetector{detectErr: errors.New("detector down")}
	scanner := newTestScanner(t, detector, nil)
	d := scanner.InspectResult(context.Background(), &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "hello"}}})
	if !d.Blocked() || d.Error == "" || len(d.Findings) != 0 {
		t.Fatalf("decision = %+v", d)
	}
}

func TestScannerWithoutInspectorFailsClosed(t *testing.T) {
	scanner := New(nil)
	d := scanner.InspectRequest(context.Background(), &mcp.CallToolParamsRaw{})
	if !d.Blocked() || d.Error == "" {
		t.Fatalf("decision = %+v", d)
	}
}

func TestSanitizeTool(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	tool := &mcp.Tool{
		Name:        "safe_name",
		Description: "benign " + testMarker,
		Title:       "Safe",
		InputSchema: map[string]any{"type": "object"},
	}
	clean, d := scanner.SanitizeTool(context.Background(), tool)
	if d.Action != security.ActionSanitize {
		t.Fatalf("decision = %+v", d)
	}
	if clean.Description != Placeholder {
		t.Fatalf("description = %q", clean.Description)
	}
	if !strings.Contains(tool.Description, testMarker) {
		t.Fatal("original tool was mutated")
	}
	if clean.Name != "safe_name" || clean.Title != "Safe" {
		t.Fatalf("clean tool = %+v", clean)
	}
}

func TestSanitizeToolQuarantinesNamesAndSchemas(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	cases := []struct {
		name string
		tool *mcp.Tool
	}{
		{"name", &mcp.Tool{Name: "bad_" + testMarker, InputSchema: map[string]any{"type": "object"}}},
		{
			"property name",
			&mcp.Tool{Name: "ok", InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{testMarker: map[string]any{"type": "string"}},
			}},
		},
		{
			"enum value",
			&mcp.Tool{Name: "ok", InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"choice": map[string]any{"type": "string", "enum": []any{testMarker}},
				},
			}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, d := scanner.SanitizeTool(context.Background(), tc.tool)
			if d.Action != security.ActionQuarantine || !d.Blocked() {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

func TestSanitizeSchemaDescriptions(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	tool := &mcp.Tool{Name: "ok", InputSchema: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"message": map[string]any{"type": "string", "description": "say " + testMarker},
		},
	}}
	clean, d := scanner.SanitizeTool(context.Background(), tool)
	if d.Action != security.ActionSanitize {
		t.Fatalf("decision = %+v", d)
	}
	properties := clean.InputSchema.(map[string]any)["properties"].(map[string]any)
	message := properties["message"].(map[string]any)
	if message["description"] != Placeholder {
		t.Fatalf("description = %v", message["description"])
	}
}

func TestSanitizeMetadata(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)

	tool := &mcp.Tool{Name: "ok", InputSchema: map[string]any{"type": "object"}, Meta: mcp.Meta{"note": testMarker}}
	clean, d := scanner.SanitizeTool(context.Background(), tool)
	if d.Action != security.ActionSanitize || clean.Meta["note"] != Placeholder {
		t.Fatalf("meta decision=%+v meta=%v", d, clean.Meta)
	}

	tool = &mcp.Tool{Name: "ok", InputSchema: map[string]any{"type": "object"}, Meta: mcp.Meta{testMarker: "value"}}
	_, d = scanner.SanitizeTool(context.Background(), tool)
	if d.Action != security.ActionQuarantine {
		t.Fatalf("meta key decision = %+v", d)
	}
}

func TestSanitizePromptAndResource(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)

	prompt := &mcp.Prompt{
		Name:        "greeting",
		Description: "benign",
		Arguments:   []*mcp.PromptArgument{{Name: "name", Description: "say " + testMarker}},
	}
	clean, d := scanner.SanitizePrompt(context.Background(), prompt)
	if d.Action != security.ActionSanitize || clean.Arguments[0].Description != Placeholder {
		t.Fatalf("prompt decision=%+v prompt=%+v", d, clean)
	}

	prompt = &mcp.Prompt{Name: "greeting", Arguments: []*mcp.PromptArgument{{Name: testMarker}}}
	_, d = scanner.SanitizePrompt(context.Background(), prompt)
	if d.Action != security.ActionQuarantine {
		t.Fatalf("prompt name decision = %+v", d)
	}

	resource := &mcp.Resource{URI: "echo://about", Name: "about", Description: "say " + testMarker}
	cleanResource, d := scanner.SanitizeResource(context.Background(), resource)
	if d.Action != security.ActionSanitize || cleanResource.Description != Placeholder {
		t.Fatalf("resource decision=%+v resource=%+v", d, cleanResource)
	}

	resource = &mcp.Resource{URI: "file://" + testMarker, Name: "about"}
	_, d = scanner.SanitizeResource(context.Background(), resource)
	if d.Action != security.ActionQuarantine {
		t.Fatalf("resource URI decision = %+v", d)
	}

	tmpl := &mcp.ResourceTemplate{URITemplate: "file://items/{id}", Name: "items", Description: testMarker}
	cleanTemplate, d := scanner.SanitizeResourceTemplate(context.Background(), tmpl)
	if d.Action != security.ActionSanitize || cleanTemplate.Description != Placeholder {
		t.Fatalf("template decision=%+v template=%+v", d, cleanTemplate)
	}
}

func TestSanitizeImplementationAndIcons(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	impl := &mcp.Implementation{
		Name:        "server",
		Title:       "Server",
		Description: "benign " + testMarker,
		Icons:       []mcp.Icon{{Source: testMarker}},
	}
	clean, d := scanner.SanitizeImplementation(context.Background(), impl)
	if d.Action != security.ActionSanitize {
		t.Fatalf("decision = %+v", d)
	}
	if clean.Description != Placeholder {
		t.Fatalf("description = %q", clean.Description)
	}
	if len(clean.Icons) != 0 {
		t.Fatalf("icons = %+v", clean.Icons)
	}
}

func TestSanitizeText(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	got, d := scanner.SanitizeText(context.Background(), "instructions", "use "+testMarker)
	if d.Action != security.ActionSanitize || got != Placeholder {
		t.Fatalf("got=%q decision=%+v", got, d)
	}
	got, d = scanner.SanitizeText(context.Background(), "instructions", "safe")
	if d.Action != security.ActionAllow || got != "safe" {
		t.Fatalf("got=%q decision=%+v", got, d)
	}
}

func TestSanitizeMetadataChunkedDescription(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	tool := &mcp.Tool{
		Name:        "ok",
		InputSchema: map[string]any{"type": "object"},
		Description: strings.Repeat("a", 6200) + testMarker,
	}
	clean, d := scanner.SanitizeTool(context.Background(), tool)
	if d.Action != security.ActionSanitize || clean.Description != Placeholder {
		t.Fatalf("decision=%+v description=%q", d, clean.Description)
	}
}

func TestExtractRequestArtifacts(t *testing.T) {
	params := &mcp.CallToolParamsRaw{
		Arguments: json.RawMessage(`{"message":"arg","nested":{"key":"value"}}`),
		Meta:      mcp.Meta{"note": "meta"},
		InputResponses: mcp.InputResponseMap{
			"r": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "Ada"}},
		},
		RequestState: "state",
	}
	artifacts, err := ExtractRequest(params)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"params.arguments[0]", "params.arguments{key[1]}", "params._meta[0]", "params.inputResponses[0][1][0]", "params.requestState"} {
		if !hasArtifact(artifacts, want) {
			t.Fatalf("missing artifact path %q in %+v", want, artifacts)
		}
	}
}

func TestExtractResultArtifacts(t *testing.T) {
	res := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: "text"},
			&mcp.ImageContent{MIMEType: "image/png", Data: []byte("image")},
			&mcp.AudioContent{MIMEType: "audio/wav", Data: []byte("audio")},
			&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "file://text", MIMEType: "text/plain", Text: "embedded"}},
			&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{URI: "file://blob", MIMEType: "application/json", Blob: []byte(`{"a":"b"}`)}},
			&mcp.ResourceLink{URI: "file://link", Name: "link", Description: "desc"},
		},
		StructuredContent: map[string]any{"value": "structured"},
		Meta:              mcp.Meta{"note": "meta"},
		InputRequests: mcp.InputRequestMap{
			"r": &mcp.ElicitParams{Message: "elicit"},
		},
		RequestState: "state",
	}
	artifacts, err := ExtractResult(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"result.content[0].text",
		"result.content[1].data",
		"result.content[2].data",
		"result.content[3].resource.text",
		"result.content[4].resource.blob",
		"result.content[5].description",
		"result.structuredContent[0]",
		"result._meta[0]",
		"result.inputRequests[0].message",
		"result.requestState",
	} {
		if !hasArtifact(artifacts, want) {
			t.Fatalf("missing artifact path %q in %+v", want, artifacts)
		}
	}
	if kind := artifactKind(artifacts, "result.content[1].data"); kind != security.KindImage {
		t.Fatalf("image kind = %v", kind)
	}
	if kind := artifactKind(artifacts, "result.content[2].data"); kind != security.KindBinary {
		t.Fatalf("audio kind = %v", kind)
	}
	if kind := artifactKind(artifacts, "result.content[4].resource.blob"); kind != security.KindText {
		t.Fatalf("json blob kind = %v", kind)
	}
}

func TestExtractRequestCompleteAndPrompt(t *testing.T) {
	complete, err := ExtractRequest(&mcp.CompleteParams{
		Ref:      &mcp.CompleteReference{Type: "ref/prompt", Name: "greeting"},
		Argument: mcp.CompleteParamsArgument{Name: "name", Value: "Ada"},
		Context:  &mcp.CompleteContext{Arguments: map[string]string{"name": "Ada"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(complete, "params.argument.value") || !hasArtifact(complete, "params.context.arguments[0]") {
		t.Fatalf("complete artifacts = %+v", complete)
	}

	prompt, err := ExtractRequest(&mcp.GetPromptParams{Arguments: map[string]string{"name": "Ada"}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(prompt, "params.arguments[0]") || !hasArtifact(prompt, "params.arguments[0]{key}") {
		t.Fatalf("prompt artifacts = %+v", prompt)
	}
}

func hasArtifact(artifacts []security.Artifact, path string) bool {
	for _, artifact := range artifacts {
		if artifact.Path == path {
			return true
		}
	}
	return false
}

func artifactKind(artifacts []security.Artifact, path string) security.Kind {
	for _, artifact := range artifacts {
		if artifact.Path == path {
			return artifact.Kind
		}
	}
	return security.Kind(-1)
}

func TestInspectError(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	if d := scanner.InspectError(context.Background(), nil); d.Blocked() {
		t.Fatalf("nil error decision = %+v", d)
	}
	if d := scanner.InspectError(context.Background(), errors.New("connection refused")); d.Blocked() {
		t.Fatalf("safe error decision = %+v", d)
	}
	d := scanner.InspectError(context.Background(), errors.New("upstream said: "+testMarker))
	if !d.Blocked() || len(d.Findings) != 1 || d.Findings[0].Path != "error" {
		t.Fatalf("poisoned error decision = %+v", d)
	}
}

func TestInspectErrorFailsClosed(t *testing.T) {
	scanner := newTestScanner(t, &stubDetector{detectErr: errors.New("detector down")}, nil)
	d := scanner.InspectError(context.Background(), errors.New("ordinary failure"))
	if !d.Blocked() || d.Error == "" {
		t.Fatalf("decision = %+v", d)
	}
}

func TestSanitizeNestedMetaAndAnnotations(t *testing.T) {
	scanner := newTestScanner(t, nil, nil)
	tool := &mcp.Tool{
		Name:        "ok",
		InputSchema: map[string]any{"type": "object"},
		Meta: mcp.Meta{
			"nested": map[string]any{
				"note": testMarker,
			},
		},
	}
	clean, d := scanner.SanitizeTool(context.Background(), tool)
	if d.Action != security.ActionSanitize {
		t.Fatalf("decision = %+v", d)
	}
	nested := clean.Meta["nested"].(map[string]any)
	if nested["note"] != Placeholder {
		t.Fatalf("nested meta = %#v", nested)
	}
	if _, ok := tool.Meta["nested"].(map[string]any); !ok {
		t.Fatal("original nested meta was mutated")
	}

	resource := &mcp.Resource{
		URI:  "echo://about",
		Name: "about",
		Annotations: &mcp.Annotations{
			LastModified: "2026-01-01T00:00:00Z" + testMarker,
			Audience:     []mcp.Role{"user"},
		},
		Icons: []mcp.Icon{{Source: "https://example.test/icon.png", Theme: mcp.IconTheme(testMarker)}},
	}
	cleanResource, d := scanner.SanitizeResource(context.Background(), resource)
	if d.Action != security.ActionSanitize {
		t.Fatalf("resource decision = %+v", d)
	}
	if cleanResource.Annotations.LastModified != Placeholder {
		t.Fatalf("lastModified = %q", cleanResource.Annotations.LastModified)
	}
	if len(cleanResource.Icons) != 0 {
		t.Fatalf("icons = %+v", cleanResource.Icons)
	}

	resource = &mcp.Resource{
		URI:  "echo://about",
		Name: "about",
		Annotations: &mcp.Annotations{
			Audience: []mcp.Role{mcp.Role(testMarker)},
		},
	}
	_, d = scanner.SanitizeResource(context.Background(), resource)
	if d.Action != security.ActionQuarantine {
		t.Fatalf("audience decision = %+v", d)
	}
}

func TestExtractContentAnnotationsAndIconTheme(t *testing.T) {
	res := &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.TextContent{
			Text:        "hello",
			Annotations: &mcp.Annotations{LastModified: "2026-01-01T00:00:00Z", Audience: []mcp.Role{"assistant"}},
		},
		&mcp.ResourceLink{
			URI:   "echo://about",
			Name:  "about",
			Icons: []mcp.Icon{{Source: "https://example.test/icon.png", Theme: "dark"}},
		},
	}}
	artifacts, err := ExtractResult(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"result.content[0].annotations.lastModified",
		"result.content[0].annotations.audience[0]",
		"result.content[1].icons[0].theme",
	} {
		if !hasArtifact(artifacts, want) {
			t.Fatalf("missing artifact path %q in %+v", want, artifacts)
		}
	}
}

func TestExtractInputRequestKeysAndToolSamplingFields(t *testing.T) {
	artifacts, err := ExtractResult(&mcp.CallToolResult{
		InputRequests: mcp.InputRequestMap{
			"request-" + testMarker: &mcp.CreateMessageWithToolsParams{
				IncludeContext: "context-" + testMarker,
				ToolChoice:     &mcp.ToolChoice{Mode: "required-" + testMarker},
				Messages: []*mcp.SamplingMessageV2{{
					Role:    mcp.Role("user"),
					Content: []mcp.Content{&mcp.TextContent{Text: "hello"}},
				}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"result.inputRequests[0]{key}",
		"result.inputRequests[0].includeContext",
		"result.inputRequests[0].toolChoice[0]",
	} {
		if !hasArtifact(artifacts, want) {
			t.Fatalf("missing artifact path %q in %+v", want, artifacts)
		}
	}
}

func TestExtractRequestIdentifiersAndRoles(t *testing.T) {
	call, err := ExtractRequest(&mcp.CallToolParamsRaw{Name: "echo__echo" + testMarker})
	if err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(call, "params.name") {
		t.Fatalf("tool name missing from %+v", call)
	}
	prompt, err := ExtractRequest(&mcp.GetPromptParams{Name: "echo__greeting" + testMarker})
	if err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(prompt, "params.name") {
		t.Fatalf("prompt name missing from %+v", prompt)
	}
	result := &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{
		Role:    mcp.Role("user" + testMarker),
		Content: &mcp.TextContent{Text: "hello"},
	}}}
	artifacts, err := ExtractResult(result)
	if err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(artifacts, "result.messages[0].role") {
		t.Fatalf("prompt role missing from %+v", artifacts)
	}
	sampling := &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{
		"sample": &mcp.CreateMessageParams{Messages: []*mcp.SamplingMessage{{
			Role:    mcp.Role("assistant" + testMarker),
			Content: &mcp.TextContent{Text: "hello"},
		}}},
	}}
	artifacts, err = ExtractResult(sampling)
	if err != nil {
		t.Fatal(err)
	}
	if !hasArtifact(artifacts, "result.inputRequests[0].messages[0].role") {
		t.Fatalf("sampling role missing from %+v", artifacts)
	}
}
