package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

var ErrSessionExpired = errors.New("upstream session expired (HTTP 404)")

// HeaderProvider dynamically supplies per-request headers (e.g. OAuth 2.1 broker tokens).
type HeaderProvider func(ctx context.Context) (map[string]string, error)

type StreamableHTTPTransport struct {
	name           string
	cfg            config.UpstreamConfig
	url            string
	headers        map[string]string
	headerProvider HeaderProvider
	client         *http.Client

	sessionMu sync.RWMutex
	sessionID string

	recvCh    chan json.RawMessage
	doneCh    chan error
	closeOnce sync.Once
}

func NewStreamableHTTPTransport(name string, cfg config.UpstreamConfig, resolvedHeaders map[string]string) *StreamableHTTPTransport {
	return &StreamableHTTPTransport{
		name:    name,
		cfg:     cfg,
		url:     cfg.URL,
		headers: resolvedHeaders,
		recvCh:  make(chan json.RawMessage, 64),
		doneCh:  make(chan error, 1),
	}
}

// SetHeaderProvider registers a dynamic token/header broker callback.
func (t *StreamableHTTPTransport) SetHeaderProvider(fn HeaderProvider) {
	t.headerProvider = fn
}

func (t *StreamableHTTPTransport) Start(ctx context.Context) error {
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
	t.client = &http.Client{
		Transport: httpTr,
		Timeout:   60 * time.Second,
	}
	return nil
}

func (t *StreamableHTTPTransport) Send(ctx context.Context, msg json.RawMessage) error {
	if t.client == nil {
		return errors.New("http transport not started")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(msg))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	if t.headerProvider != nil {
		extra, err := t.headerProvider(ctx)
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

	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("http post to %s: %w", t.url, err)
	}
	defer resp.Body.Close()

	if newSID := resp.Header.Get("Mcp-Session-Id"); newSID != "" {
		t.sessionMu.Lock()
		t.sessionID = newSID
		t.sessionMu.Unlock()
	}

	// Session expired on remote server; clear so caller/next handshake can re-init
	if resp.StatusCode == http.StatusNotFound && sid != "" {
		t.sessionMu.Lock()
		t.sessionID = ""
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

	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "text/event-stream") {
		return t.consumeSSE(resp.Body)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONRPCFrameSize))
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		t.recvCh <- json.RawMessage(trimmed)
	}
	return nil
}

func (t *StreamableHTTPTransport) consumeSSE(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxJSONRPCFrameSize)

	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		raw := json.RawMessage(append([]byte(nil), payload...))
		if json.Valid(raw) {
			t.recvCh <- raw
		}
	}
	return scanner.Err()
}

func (t *StreamableHTTPTransport) Receive() <-chan json.RawMessage {
	return t.recvCh
}

func (t *StreamableHTTPTransport) Done() <-chan error {
	return t.doneCh
}

func (t *StreamableHTTPTransport) PID() int {
	return 0
}

func (t *StreamableHTTPTransport) Close() error {
	t.closeOnce.Do(func() {
		close(t.recvCh)
		close(t.doneCh)
	})
	return nil
}
