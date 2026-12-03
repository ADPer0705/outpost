package audit

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoggerSubscribeCloseRace(t *testing.T) {
	for i := 0; i < 40; i++ {
		l, err := NewSignedLogger("", "", nil)
		if err != nil {
			t.Fatalf("NewSignedLogger: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, ch, unsub := l.Subscribe(10)
			defer unsub()
			for range ch {
			}
		}()
		go func() {
			defer wg.Done()
			l.Record(Event{ClientID: "c1", Method: "tools/call", Verdict: "ALLOW"})
			_ = l.Close()
		}()
		wg.Wait()
	}
}

func TestNormalizeTraceAndSpanIDs(t *testing.T) {
	if got := normalizeTraceID("0123456789ABCDEF0123456789abcdef"); got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("normalizeTraceID valid 32 = %q", got)
	}
	if got := normalizeTraceID("0123456789ABCDEF"); got != "00000000000000000123456789abcdef" {
		t.Fatalf("normalizeTraceID valid 16 = %q", got)
	}
	for _, bad := range []string{"", "zzzzzzzzzzzzzzzz", "0000000000000000", "00000000000000000000000000000000", "not-hex-at-all-32-chars-xxxxxxxx"} {
		got := normalizeTraceID(bad)
		if len(got) != 32 || !isValidHexID(got) {
			t.Fatalf("normalizeTraceID(%q) = %q, want valid 32-hex fallback", bad, got)
		}
	}

	if got := normalizeSpanID("0123456789ABCDEF"); got != "0123456789abcdef" {
		t.Fatalf("normalizeSpanID valid 16 = %q", got)
	}
	for _, bad := range []string{"", "0000000000000000", "gggggggggggggggg"} {
		got := normalizeSpanID(bad)
		if len(got) != 16 || !isValidHexID(got) {
			t.Fatalf("normalizeSpanID(%q) = %q, want valid 16-hex fallback", bad, got)
		}
	}
}

func TestOTLPExporterSend(t *testing.T) {
	var hits atomic.Int32
	var gotPath atomic.Value
	var gotStatus atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPath.Store(r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []struct {
						Status struct {
							Code int32 `json:"code"`
						} `json:"status"`
					} `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal(body, &payload); err == nil &&
			len(payload.ResourceSpans) == 1 &&
			len(payload.ResourceSpans[0].ScopeSpans) == 1 &&
			len(payload.ResourceSpans[0].ScopeSpans[0].Spans) == 1 {
			gotStatus.Store(payload.ResourceSpans[0].ScopeSpans[0].Spans[0].Status.Code)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
	}))
	defer srv.Close()

	exp := newOTLPExporter(srv.URL)
	if exp == nil {
		t.Fatal("expected non-nil otlpExporter")
	}
	exp.send(Event{
		Timestamp:  time.Now().UTC(),
		TraceID:    "0123456789abcdef0123456789abcdef",
		SpanID:     "0123456789abcdef",
		Method:     "tools/call",
		Verdict:    "DENY",
		Reason:     "blocked",
		DurationMs: 0,
	})

	if hits.Load() != 1 || gotPath.Load() != "/v1/traces" || gotStatus.Load() != 2 {
		t.Fatalf("unexpected OTLP request: hits=%d path=%v status=%d", hits.Load(), gotPath.Load(), gotStatus.Load())
	}
}

func TestLoggerNilReceiverSafe(t *testing.T) {
	var l *Logger
	l.Record(Event{ClientID: "c1", Method: "tools/call", Verdict: "ALLOW"})
	hist, ch, unsub := l.Subscribe(10)
	if hist != nil {
		t.Fatalf("expected nil history from nil Logger.Subscribe, got %+v", hist)
	}
	if _, ok := <-ch; ok {
		t.Fatal("expected closed channel from nil Logger.Subscribe")
	}
	unsub()
	if err := l.Close(); err != nil {
		t.Fatalf("nil Logger.Close() = %v, want nil", err)
	}
}
