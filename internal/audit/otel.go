package audit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// otlpExporter asynchronously ships [Event] records as OTLP/HTTP JSON trace
// spans to a configured collector endpoint.
//
// Owned by [Logger] and driven from [Logger.loop]. Uses a bounded 8-slot
// semaphore and a 1.5s HTTP client timeout so collector outages never back
// pressure the audit pipeline.
type otlpExporter struct {
	endpoint string
	client   *http.Client
	sem      chan struct{}
	wg       sync.WaitGroup
}

// newOTLPExporter builds an OTLP/HTTP trace exporter for endpoint, returning
// nil when endpoint is blank. Trailing slashes are trimmed and `/v1/traces` is
// appended if missing.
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

// export dispatches ev on a background goroutine if an exporter is configured
// and one of the 8 concurrency slots is free; otherwise ev is dropped.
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

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() { <-e.sem }()
		e.send(ev)
	}()
}

func (e *otlpExporter) wait() {
	if e == nil {
		return
	}
	e.wg.Wait()
}

// send encodes ev as an OTLP `ExportTraceServiceRequest` JSON payload (service
// `"outpost"`, scope `"outpost.audit"`, `SPAN_KIND_SERVER`) and POSTs it to
// `e.endpoint`. Durations below 1ms are clamped to 1ms, any verdict other than
// `"ALLOW"` is marked `STATUS_CODE_ERROR`, response bodies are drained for
// keep-alive reuse, and HTTP/network errors are ignored.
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
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}
}

// kvAttr formats a string key-value attribute in OTLP JSON representation.
func kvAttr(k, v string) map[string]any {
	return map[string]any{
		"key":   k,
		"value": map[string]any{"stringValue": v},
	}
}

// isValidHexID reports whether s consists solely of ASCII hex digits and
// contains at least one non-zero digit.
func isValidHexID(s string) bool {
	if s == "" {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
		if c != '0' {
			nonZero = true
		}
	}
	return nonZero
}

// normalizeTraceID returns a valid lowercase 32-hex W3C trace ID: valid 32-hex
// inputs are lowercased, valid 16-hex inputs are left-padded with zeros, and
// invalid or all-zero inputs receive a random 16-byte hex ID.
func normalizeTraceID(id string) string {
	cleaned := strings.TrimSpace(id)
	if len(cleaned) == 32 && isValidHexID(cleaned) {
		return strings.ToLower(cleaned)
	}
	if len(cleaned) == 16 && isValidHexID(cleaned) {
		return "0000000000000000" + strings.ToLower(cleaned)
	}
	return randomHex(16)
}

// normalizeSpanID returns a valid lowercase 16-hex W3C span ID, generating a
// random 8-byte hex ID for invalid, wrong-length, or all-zero inputs.
func normalizeSpanID(id string) string {
	cleaned := strings.TrimSpace(id)
	if len(cleaned) == 16 && isValidHexID(cleaned) {
		return strings.ToLower(cleaned)
	}
	return randomHex(8)
}

// randomHex returns n cryptographically random bytes encoded as lowercase hex.
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
