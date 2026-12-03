package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestBuildFactory(t *testing.T) {
	st, err := Build("fs", config.UpstreamConfig{Transport: "stdio", Command: "/bin/true"}, nil, nil)
	if err != nil {
		t.Fatalf("Build stdio: %v", err)
	}
	if _, ok := st.(*StdioTransport); !ok {
		t.Fatalf("expected *StdioTransport, got %T", st)
	}

	ht, err := Build("web", config.UpstreamConfig{Transport: "streamable_http", URL: "https://example.com/mcp"}, nil, nil)
	if err != nil {
		t.Fatalf("Build streamable_http: %v", err)
	}
	if _, ok := ht.(*StreamableHTTPTransport); !ok {
		t.Fatalf("expected *StreamableHTTPTransport, got %T", ht)
	}

	if _, err := Build("bad", config.UpstreamConfig{Transport: "grpc"}, nil, nil); err == nil {
		t.Fatal("expected unsupported transport error")
	}
}

func TestStreamableHTTPJSONSSEAndSessionExpiry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dyn-tok" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req["method"] {
		case "init":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		case "notify":
			w.WriteHeader(http.StatusAccepted)
		case "sse":
			w.Header().Set("Content-Type", "Text/Event-Stream; charset=utf-8")
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":2}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":3}\ndata: {\"jsonrpc\":\"2.0\",\"id\":4}\ndata: [DONE]\n\n")
		case "expired":
			w.WriteHeader(http.StatusNotFound)
		default:
			http.Error(w, "unknown", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	tr := NewStreamableHTTPTransport("srv", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           srv.URL,
		AllowLoopback: true,
	}, map[string]string{"X-Static": "1"})
	tr.SetHeaderProvider(func(context.Context) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer dyn-tok"}, nil
	})
	if err := tr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = tr.Close() }()

	if tr.PID() != 0 {
		t.Fatalf("expected PID 0 for HTTP transport, got %d", tr.PID())
	}

	// 1. JSON response sets session ID.
	if err := tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"init"}`)); err != nil {
		t.Fatalf("init Send: %v", err)
	}
	got1 := <-tr.Receive()
	if !strings.Contains(string(got1), `"ok":true`) {
		t.Fatalf("unexpected init frame: %s", got1)
	}

	// 2. HTTP 202 Accepted succeeds without emitting a frame.
	if err := tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","method":"notify"}`)); err != nil {
		t.Fatalf("notify Send: %v", err)
	}

	// 3. Multi-line SSE and back-to-back JSON data lines emit 3 frames, skipping [DONE].
	if err := tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":2,"method":"sse"}`)); err != nil {
		t.Fatalf("sse Send: %v", err)
	}
	for _, wantID := range []string{`"id":2`, `"id":3`, `"id":4`} {
		frame := <-tr.Receive()
		if !strings.Contains(string(frame), wantID) {
			t.Fatalf("expected %s in SSE frame %s", wantID, frame)
		}
	}

	// 4. HTTP 404 with active session returns ErrSessionExpired.
	err := tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":5,"method":"expired"}`))
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
}

func TestStreamableHTTPCloseCancelsConcurrentSend(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	tr := NewStreamableHTTPTransport("slow", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           srv.URL,
		AllowLoopback: true,
	}, nil)
	if err := tr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	var wg sync.WaitGroup
	var sendErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendErr = tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"slow"}`))
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HTTP request to reach server")
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()
	if sendErr == nil {
		t.Fatal("expected in-flight Send error after Close")
	}
	if _, ok := <-tr.Receive(); ok {
		t.Fatal("expected Receive channel closed")
	}
	if _, ok := <-tr.Done(); ok {
		t.Fatal("expected Done channel closed")
	}
	// Send after Close fails cleanly without panicking.
	if err := tr.Send(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Fatal("expected Send after Close to fail")
	}
}

func TestStreamableHTTPRedirectStripsCrossOriginCredentials(t *testing.T) {
	tr := NewStreamableHTTPTransport("redir", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           "https://origin.example.com/mcp",
		AllowLoopback: true,
	}, map[string]string{"X-Api-Key": "secret"})
	if err := tr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = tr.Close() }()

	origURL, _ := url.Parse("https://origin.example.com/mcp")
	otherURL, _ := url.Parse("https://other.example.com/mcp")
	via := []*http.Request{{URL: origURL}}

	req := &http.Request{
		URL: otherURL,
		Header: http.Header{
			"Authorization":  {"Bearer tok"},
			"Mcp-Session-Id": {"sess-1"},
			"X-Api-Key":      {"secret"},
		},
	}
	if err := tr.client.CheckRedirect(req, via); err != nil {
		t.Fatalf("CheckRedirect: %v", err)
	}
	for _, h := range []string{"Authorization", "Mcp-Session-Id", "X-Api-Key"} {
		if req.Header.Get(h) != "" {
			t.Fatalf("expected header %s stripped on cross-origin redirect", h)
		}
	}

	fileURL, _ := url.Parse("file:///etc/passwd")
	if err := tr.client.CheckRedirect(&http.Request{URL: fileURL}, via); err == nil {
		t.Fatal("expected non-HTTP redirect scheme blocked")
	}
}

func TestStreamableHTTP200InvalidJSONAndEmptyBody(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "invalid":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>" + strings.Repeat("x", 512) + "</html>"))
		case "empty":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("   \n\t "))
		}
	}))
	defer srv.Close()

	tr := NewStreamableHTTPTransport("srv", config.UpstreamConfig{
		Transport:     "streamable_http",
		URL:           srv.URL,
		AllowLoopback: true,
	}, nil)
	if err := tr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = tr.Close() }()

	mode = "invalid"
	start := time.Now()
	err := tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err == nil || !strings.Contains(err.Error(), "invalid JSON in upstream HTTP 200 response") {
		t.Fatalf("expected invalid JSON error on HTTP 200, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Send took too long on invalid JSON: %v", time.Since(start))
	}
	if len(err.Error()) > 350 {
		t.Fatalf("expected bounded error snippet (<=256 bytes body), got len=%d: %q", len(err.Error()), err.Error())
	}

	mode = "empty"
	if err := tr.Send(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
		t.Fatalf("expected empty HTTP 200 body to return nil, got %v", err)
	}
}
