package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

// =============================================================================
// Errors & types
// =============================================================================

// ErrSessionExpired signals that the remote MCP server rejected the active
// `Mcp-Session-Id` with HTTP 404.
//
// In the proxy, `internal/multiplexer` checks `errors.Is(err,
// ErrSessionExpired)` on [StreamableHTTPTransport.Send] failures to clear stale
// session state and re-initialize the upstream MCP handshake.
var ErrSessionExpired = errors.New("upstream session expired (HTTP 404)")

// HeaderProvider dynamically supplies per-request HTTP headers (such as freshly
// minted OAuth 2.1 access tokens) for [StreamableHTTPTransport.Send].
//
// In the proxy, `internal/daemon` wires `broker.Manager.HeaderProvider` onto
// HTTP transports via [StreamableHTTPTransport.SetHeaderProvider].
type HeaderProvider func(ctx context.Context) (map[string]string, error)

// StreamableHTTPTransport implements [UpstreamTransport] over HTTP POST
// requests and Server-Sent Events (SSE) for remote MCP servers.
//
// In the proxy, [Build] constructs StreamableHTTPTransport for
// `streamable_http` upstreams, `internal/daemon` attaches OAuth header
// providers, `internal/supervisor` manages Start/Done/Close, and
// `internal/multiplexer` sends requests and consumes responses from Receive.
//
// StreamableHTTPTransport enforces [SafeDialer] anti-SSRF pinning, TLS 1.2+
// via [BuildTLSConfig], cross-origin redirect credential stripping, a 10 MiB
// frame limit, and synchronized Send/Close shutdown.
type StreamableHTTPTransport struct {
	name    string
	cfg     config.UpstreamConfig
	url     string
	headers map[string]string

	mu             sync.RWMutex
	headerProvider HeaderProvider
	client         *http.Client
	closed         bool

	sessionMu sync.RWMutex
	sessionID string

	closeCtx    context.Context
	closeCancel context.CancelFunc
	sendWG      sync.WaitGroup

	recvCh    chan json.RawMessage
	doneCh    chan error
	closeOnce sync.Once
}

// =============================================================================
// Construction & lifecycle
// =============================================================================

// NewStreamableHTTPTransport creates an unstarted [StreamableHTTPTransport]
// for the named upstream using pre-resolved static headers.
//
// In the proxy, [Build] calls NewStreamableHTTPTransport when
// `cfg.Transport == "streamable_http"`.
//
// `resolvedHeaders` is cloned defensively so caller mutations do not affect
// subsequent requests; call [StreamableHTTPTransport.Start] before Send.
func NewStreamableHTTPTransport(
	name string,
	cfg config.UpstreamConfig,
	resolvedHeaders map[string]string,
) *StreamableHTTPTransport {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &StreamableHTTPTransport{
		name:        name,
		cfg:         cfg,
		url:         cfg.URL,
		headers:     maps.Clone(resolvedHeaders),
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
		recvCh:      make(chan json.RawMessage, 64),
		doneCh:      make(chan error, 1),
	}
}

// SetHeaderProvider registers a dynamic token/header callback invoked on each
// [StreamableHTTPTransport.Send].
//
// In the proxy, `internal/daemon` calls SetHeaderProvider to integrate
// `internal/broker` OAuth 2.1 tokens without storing them in static headers.
//
// Safe for concurrent use with Start and Send; a nil provider clears dynamic
// header injection.
func (t *StreamableHTTPTransport) SetHeaderProvider(fn HeaderProvider) {
	t.mu.Lock()
	t.headerProvider = fn
	t.mu.Unlock()
}

// Start validates the upstream URL and initializes the hardened `http.Client`
// with [BuildTLSConfig], [SafeDialer], and cross-origin redirect protection.
//
// In the proxy, `internal/supervisor` calls Start when launching or restarting
// a `streamable_http` upstream.
//
// Fails if `cfg.URL` is empty, TLS configuration fails, or the transport has
// already been closed.
func (t *StreamableHTTPTransport) Start(_ context.Context) error {
	if t.url == "" {
		return errors.New("streamable_http upstream requires non-empty url")
	}

	tlsCfg, err := BuildTLSConfig(t.cfg.TLS)
	if err != nil {
		return err
	}
	dialer := NewSafeDialer(t.cfg.AllowLoopback)
	httpTr := &http.Transport{
		DialContext:       dialer.DialContext,
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		MaxIdleConns:      16,
		IdleConnTimeout:   90 * time.Second,
	}
	client := &http.Client{
		Transport: httpTr,
		Timeout:   60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("disallowed redirect scheme %q", req.URL.Scheme)
			}
			if len(via) > 0 {
				prevHTTPS := strings.EqualFold(via[len(via)-1].URL.Scheme, "https")
				nextHTTPS := strings.EqualFold(req.URL.Scheme, "https")
				if prevHTTPS && !nextHTTPS {
					return errors.New("refusing https to http redirect downgrade")
				}
				if !sameOrigin(via[0].URL, req.URL) {
					req.Header.Del("Authorization")
					req.Header.Del("Proxy-Authorization")
					req.Header.Del("Cookie")
					req.Header.Del("Mcp-Session-Id")
					for k := range t.headers {
						req.Header.Del(k)
					}
				}
			}
			return nil
		},
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		httpTr.CloseIdleConnections()
		return errors.New("http transport closed")
	}
	t.client = client
	return nil
}

// Receive returns the channel of inbound JSON-RPC frames decoded from HTTP
// responses and SSE streams.
//
// In the proxy, `internal/multiplexer` reads from Receive to correlate
// responses with pending client requests.
//
// Closed by [StreamableHTTPTransport.Close] after all active Send calls finish.
func (t *StreamableHTTPTransport) Receive() <-chan json.RawMessage {
	return t.recvCh
}

// Done returns a channel that is closed when [StreamableHTTPTransport.Close]
// completes.
//
// In the proxy, `internal/supervisor` monitors Done to detect transport
// shutdown.
//
// Unlike [StdioTransport], HTTP transports do not exit asynchronously unless
// Close is called.
func (t *StreamableHTTPTransport) Done() <-chan error {
	return t.doneCh
}

// PID returns 0 because HTTP transports do not spawn a local child process.
//
// In the proxy, `internal/supervisor` queries PID for status reporting and
// diagnostics.
//
// Always returns 0.
func (t *StreamableHTTPTransport) PID() int {
	return 0
}

// Close cancels in-flight HTTP requests, closes idle connections, waits for
// active Send calls to exit, and closes [StreamableHTTPTransport.Receive] and
// [StreamableHTTPTransport.Done].
//
// In the proxy, `internal/supervisor` calls Close during shutdown, upstream
// reload, or restart.
//
// Idempotent and safe to call concurrently with [StreamableHTTPTransport.Send].
func (t *StreamableHTTPTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.closeCancel()
		client := t.client
		t.mu.Unlock()

		if client != nil {
			client.CloseIdleConnections()
		}
		t.sendWG.Wait()
		close(t.recvCh)
		close(t.doneCh)
	})
	return nil
}

// =============================================================================
// Sending & SSE decoding
// =============================================================================

// Send posts a JSON-RPC message to the upstream MCP endpoint and delivers
// JSON or SSE response frames to [StreamableHTTPTransport.Receive].
//
// In the proxy, `internal/multiplexer` calls Send for every outbound MCP
// request or notification routed to a `streamable_http` upstream.
//
// Tracks `Mcp-Session-Id` across requests, returns [ErrSessionExpired] on
// HTTP 404 when a session ID was sent, rejects JSON bodies exceeding
// `maxJSONRPCFrameSize` (10 MiB), and aborts cleanly if
// [StreamableHTTPTransport.Close] is called.
func (t *StreamableHTTPTransport) Send(ctx context.Context, msg json.RawMessage) error {
	t.mu.RLock()
	if t.closed {
		t.mu.RUnlock()
		return errors.New("http transport closed")
	}
	client := t.client
	hp := t.headerProvider
	if client == nil {
		t.mu.RUnlock()
		return errors.New("http transport not started")
	}
	t.sendWG.Add(1)
	t.mu.RUnlock()
	defer t.sendWG.Done()

	reqCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.closeCtx, cancel)
	defer stop()
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, t.url, bytes.NewReader(msg))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	if hp != nil {
		extra, err := hp(reqCtx)
		if err != nil {
			return fmt.Errorf("broker headers: %w", err)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
	}

	t.sessionMu.RLock()
	sid := t.sessionID
	t.sessionMu.RUnlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("http post to %s: %w", t.url, err)
	}
	defer resp.Body.Close()

	if newSID := resp.Header.Get("Mcp-Session-Id"); newSID != "" {
		t.sessionMu.Lock()
		t.sessionID = newSID
		t.sessionMu.Unlock()
	}

	// Session expired on remote server; clear only if another goroutine has not
	// already re-initialized and replaced sid.
	if resp.StatusCode == http.StatusNotFound && sid != "" {
		t.sessionMu.Lock()
		if t.sessionID == sid {
			t.sessionID = ""
		}
		t.sessionMu.Unlock()
		return ErrSessionExpired
	}

	if resp.StatusCode == http.StatusAccepted {
		return nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("upstream HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		return t.consumeSSE(reqCtx, resp.Body)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONRPCFrameSize+1))
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}
	if len(body) > maxJSONRPCFrameSize {
		return fmt.Errorf("response body exceeds max frame size (%d bytes)", maxJSONRPCFrameSize)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if !json.Valid(trimmed) {
		snippet := string(trimmed)
		if len(snippet) > 256 {
			snippet = snippet[:256]
		}
		return fmt.Errorf("invalid JSON in upstream HTTP %d response: %s", resp.StatusCode, snippet)
	}
	return t.emit(reqCtx, json.RawMessage(trimmed))
}

// emit delivers one validated JSON-RPC frame onto `t.recvCh` unless ctx or the
// transport closes first.
func (t *StreamableHTTPTransport) emit(ctx context.Context, raw json.RawMessage) error {
	select {
	case t.recvCh <- raw:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.closeCtx.Done():
		return errors.New("http transport closed")
	}
}

// consumeSSE parses Server-Sent Event `data:` lines up to
// [maxJSONRPCFrameSize] and emits each complete JSON payload to [emit].
func (t *StreamableHTTPTransport) consumeSSE(ctx context.Context, r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxJSONRPCFrameSize)

	var dataBuf []byte
	flush := func() error {
		trimmed := bytes.TrimSpace(dataBuf)
		dataBuf = dataBuf[:0]
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]")) {
			return nil
		}
		if json.Valid(trimmed) {
			raw := json.RawMessage(append([]byte(nil), trimmed...))
			return t.emit(ctx, raw)
		}
		return nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		// Flush adjacent complete JSON data lines if blank separator omitted.
		if len(dataBuf) > 0 && json.Valid(bytes.TrimSpace(dataBuf)) {
			if err := flush(); err != nil {
				return err
			}
		}
		chunk := strings.TrimPrefix(line, "data:")
		chunk = strings.TrimPrefix(chunk, " ")
		extra := len(chunk)
		if len(dataBuf) > 0 {
			extra++
		}
		if len(dataBuf)+extra > maxJSONRPCFrameSize {
			return fmt.Errorf("SSE event exceeds max frame size (%d bytes)", maxJSONRPCFrameSize)
		}
		if len(dataBuf) > 0 {
			dataBuf = append(dataBuf, '\n')
		}
		dataBuf = append(dataBuf, chunk...)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return flush()
}

// sameOrigin reports whether URLs a and b share the same scheme and host.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
