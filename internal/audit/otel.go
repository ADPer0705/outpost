package audit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type otlpExporter struct {
	endpoint string
	client   *http.Client
	sem      chan struct{}
}

func newOTLPExporter(endpoint string) *otlpExporter {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		return nil
	}
	if !strings.HasSuffix(ep, "/v1/traces") {
		ep += "/v1/traces"
	}
	return &otlpExporter{
		endpoint: ep,
		client:   &http.Client{Timeout: 1500 * time.Millisecond},
		sem:      make(chan struct{}, 8),
	}
}

func (e *otlpExporter) export(ev Event) {
	if e == nil {
		return
	}

	select {
	case e.sem <- struct{}{}:
	default:
		// Telemetry is best-effort; drop rather than stall the audit loop.
		return
	}

	go func() {
		defer func() { <-e.sem }()
		e.send(ev)
	}()
}

func (e *otlpExporter) send(ev Event) {
	traceID := normalizeTraceID(ev.TraceID)
	spanID := normalizeSpanID(ev.SpanID)
	startNano := ev.Timestamp.UnixNano()
	endNano := ev.Timestamp.Add(time.Duration(ev.DurationMs) * time.Millisecond).UnixNano()
	if endNano <= startNano {
		endNano = startNano + int64(time.Millisecond)
	}

	statusCode := 1 // STATUS_CODE_OK
	if ev.Verdict != "ALLOW" {
		statusCode = 2 // STATUS_CODE_ERROR
	}

	attrs := []any{
		kvAttr("mcp.client_id", ev.ClientID),
		kvAttr("mcp.session_id", ev.SessionID),
		kvAttr("mcp.upstream", ev.Upstream),
		kvAttr("mcp.tool", ev.Tool),
		kvAttr("mcp.tier", ev.Tier),
		kvAttr("mcp.verdict", ev.Verdict),
		kvAttr("mcp.reason", ev.Reason),
	}

	payload := map[string]any{
		"resourceSpans": []any{
			map[string]any{
				"resource": map[string]any{
					"attributes": []any{
						kvAttr("service.name", "outpost"),
					},
				},
				"scopeSpans": []any{
					map[string]any{
						"scope": map[string]any{"name": "outpost.audit"},
						"spans": []any{
							map[string]any{
								"traceId":           traceID,
								"spanId":            spanID,
								"name":              "mcp." + ev.Method,
								"kind":              2, // SPAN_KIND_SERVER
								"startTimeUnixNano": fmt.Sprintf("%d", startNano),
								"endTimeUnixNano":   fmt.Sprintf("%d", endNano),
								"attributes":        attrs,
								"status": map[string]any{
									"code":    statusCode,
									"message": ev.Reason,
								},
							},
						},
					},
				},
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func kvAttr(k, v string) map[string]any {
	return map[string]any{
		"key":   k,
		"value": map[string]any{"stringValue": v},
	}
}

func normalizeTraceID(id string) string {
	cleaned := strings.TrimSpace(id)
	if len(cleaned) == 32 {
		return cleaned
	}
	if len(cleaned) == 16 {
		return "0000000000000000" + cleaned
	}
	return randomHex(16)
}

func normalizeSpanID(id string) string {
	cleaned := strings.TrimSpace(id)
	if len(cleaned) == 16 {
		return cleaned
	}
	return randomHex(8)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
