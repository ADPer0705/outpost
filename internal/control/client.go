package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/compiler"
)

// =============================================================================
// Client & lifecycle
// =============================================================================

// Client timeouts, response limits, and audit scanner ceiling.
const (
	maxErrorBodyBytes   = 64 * 1024
	maxAuditLineBytes   = 4 * 1024 * 1024 // matches internal/audit scanner cap
	defaultRPCTimeout   = 10 * time.Second
	lifecycleRPCTimeout = 60 * time.Second
	idleConnTimeout     = 30 * time.Second
)

// Client talks to a running Outpost daemon's [Server] over its local Unix
// domain socket (`admin.sock`).
//
// Created by `internal/cli` subcommands (`status`, `upstream`, `reload`,
// `audit`, `tofu`, `approval`, `session`). Safe for concurrent use across
// goroutines and nil-safe on exported methods.
type Client struct {
	socketPath string
	httpClient *http.Client
}

// noRedirects disables HTTP redirect following on control-plane requests.
func noRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewClient returns a [Client] configured to dial socketPath over Unix domain
// sockets with redirects disabled. Its underlying `http.Client.Timeout` is set
// to 60 seconds (`lifecycleRPCTimeout`), while per-request contexts enforce 10
// seconds (`defaultRPCTimeout`) for standard unary RPCs and 60 seconds for
// lifecycle RPCs (`UpstreamAction`, `Reload`).
//
// Used throughout `internal/cli` with `GlobalOpts.SocketPath`.
func NewClient(socketPath string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
		IdleConnTimeout: idleConnTimeout,
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport:     transport,
			Timeout:       lifecycleRPCTimeout,
			CheckRedirect: noRedirects,
		},
	}
}

// Close closes idle Unix-domain connections cached by the client's transport.
// Safe to call on a nil receiver.
func (c *Client) Close() {
	if c == nil || c.httpClient == nil {
		return
	}
	if tr, ok := c.httpClient.Transport.(*http.Transport); ok && tr != nil {
		tr.CloseIdleConnections()
	}
}

// =============================================================================
// Daemon & upstream RPCs
// =============================================================================

// Status fetches the running daemon's [DaemonStatus] via `GET /v1/status`.
//
// Used by `internal/cli` (`outpost status`).
func (c *Client) Status() (*DaemonStatus, error) {
	var st DaemonStatus
	if err := c.do(http.MethodGet, "/v1/status", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Upstreams fetches the list of configured upstream MCP servers and their
// states via `GET /v1/upstreams`.
//
// Used by `internal/cli` (`outpost upstream ls`).
func (c *Client) Upstreams() ([]UpstreamStatus, error) {
	var list []UpstreamStatus
	if err := c.do(http.MethodGet, "/v1/upstreams", &list); err != nil {
		return nil, err
	}
	return list, nil
}

// UpstreamAction triggers a lifecycle action (`"start"`, `"stop"`, or
// `"restart"`) on the named upstream via `POST /v1/upstreams/{name}/{action}`.
//
// Used by `internal/cli` (`outpost upstream start|stop|restart`). Rejects
// empty name or action arguments before issuing an HTTP request.
func (c *Client) UpstreamAction(name, action string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("upstream name is required")
	}
	if strings.TrimSpace(action) == "" {
		return errors.New("upstream action is required")
	}
	path := fmt.Sprintf(
		"/v1/upstreams/%s/%s",
		url.PathEscape(name),
		url.PathEscape(action),
	)
	return c.doJSONWithTimeout(http.MethodPost, path, nil, nil, lifecycleRPCTimeout)
}

// Reload requests a live configuration and vault secret reload in the running
// daemon via `POST /v1/reload`.
//
// Used by `internal/cli` (`outpost reload`).
func (c *Client) Reload() error {
	return c.doJSONWithTimeout(http.MethodPost, "/v1/reload", nil, nil, lifecycleRPCTimeout)
}

// =============================================================================
// Security & audit RPCs
// =============================================================================

// ListTOFU fetches all recorded TOFU tool pins via `GET /v1/tofu`.
//
// Used by `internal/cli` (`outpost tofu ls`), which falls back to reading
// `tofu.json` directly if the daemon is unreachable.
func (c *Client) ListTOFU() ([]TOFUPin, error) {
	var pins []TOFUPin
	if err := c.do(http.MethodGet, "/v1/tofu", &pins); err != nil {
		return nil, err
	}
	return pins, nil
}

// ListTOFUWithStatus fetches all recorded TOFU tool pins via `GET /v1/tofu`
// alongside the server's `X-Outpost-TOFU-Tampered` tamper indicator.
func (c *Client) ListTOFUWithStatus() (pins []TOFUPin, tampered bool, err error) {
	hdr, err := c.doJSONWithHeaders(http.MethodGet, "/v1/tofu", nil, &pins, defaultRPCTimeout)
	if err != nil {
		return nil, false, err
	}
	tampered = strings.EqualFold(hdr.Get("X-Outpost-TOFU-Tampered"), "true")
	return pins, tampered, nil
}

// ListTools fetches all cached compiled tool manifests via `GET /v1/tools`.
func (c *Client) ListTools() ([]compiler.ToolManifest, error) {
	var tools []compiler.ToolManifest
	if err := c.do(http.MethodGet, "/v1/tools", &tools); err != nil {
		return nil, err
	}
	return tools, nil
}

// ApproveTOFU approves a quarantined tool pin (`"<upstream>__<tool>"`) via
// `POST /v1/tofu/approve`. Rejects an empty tool name before dialing.
//
// Used by `internal/cli` (`outpost tofu trust`).
func (c *Client) ApproveTOFU(tool string) error {
	if strings.TrimSpace(tool) == "" {
		return errors.New("tool is required")
	}
	return c.doJSON(http.MethodPost, "/v1/tofu/approve", TOFUActionRequest{Tool: tool}, nil)
}

// RevokeTOFU manually quarantines a pinned tool (`"<upstream>__<tool>"`) via
// `POST /v1/tofu/revoke`. Rejects an empty tool name before dialing.
//
// Used by `internal/cli` (`outpost tofu quarantine`).
func (c *Client) RevokeTOFU(tool string) error {
	if strings.TrimSpace(tool) == "" {
		return errors.New("tool is required")
	}
	return c.doJSON(http.MethodPost, "/v1/tofu/revoke", TOFUActionRequest{Tool: tool}, nil)
}

// ResetTOFU clears TOFU pins for upstream, or all pins when upstream is empty,
// via `POST /v1/tofu/reset`.
//
// Used by `internal/cli` (`outpost tofu reset`).
func (c *Client) ResetTOFU(upstream string) error {
	return c.doJSON(http.MethodPost, "/v1/tofu/reset", TOFUActionRequest{Upstream: upstream}, nil)
}

// ListApprovals fetches currently suspended HITL approval requests via
// `GET /v1/approvals`.
//
// Used by `internal/cli` (`outpost approval ls`).
func (c *Client) ListApprovals() ([]PendingApprovalView, error) {
	var list []PendingApprovalView
	if err := c.do(http.MethodGet, "/v1/approvals", &list); err != nil {
		return nil, err
	}
	return list, nil
}

// DecideApproval approves or denies a pending HITL request by id via
// `POST /v1/approvals/{id}/decide`.
//
// Used by `internal/cli` (`outpost approval allow` / `outpost approval deny`).
// When the target call requires second-factor verification, otp must be a valid
// 6-digit RFC 6238 TOTP code. Rejects an empty id before issuing an HTTP
// request.
func (c *Client) DecideApproval(id string, approve bool, otp, reason string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("approval id is required")
	}
	path := fmt.Sprintf("/v1/approvals/%s/decide", url.PathEscape(id))
	return c.doJSON(http.MethodPost, path, ApprovalDecisionRequest{
		Approve: approve,
		OTP:     otp,
		Reason:  reason,
	}, nil)
}

// ListSessions fetches active client sessions and their risk/taint state via
// `GET /v1/sessions`.
//
// Used by `internal/cli` (`outpost session ls`).
func (c *Client) ListSessions() ([]SessionView, error) {
	var list []SessionView
	if err := c.do(http.MethodGet, "/v1/sessions", &list); err != nil {
		return nil, err
	}
	return list, nil
}

// ResetSession clears quarantine, risk score, and taint state for the given
// session id or composite session key via `POST /v1/sessions/{id}/reset`.
//
// Used by `internal/cli` (`outpost session reset`). Rejects an empty id before
// issuing an HTTP request.
func (c *Client) ResetSession(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("session id is required")
	}
	path := fmt.Sprintf("/v1/sessions/%s/reset", url.PathEscape(id))
	return c.doJSON(http.MethodPost, path, nil, nil)
}

// StreamAudit connects to `GET /v1/audit/tail`, delivers up to lines buffered
// historical [audit.Event] entries, and—when follow is true—continues streaming
// live events until ctx is cancelled, the server closes the stream, or onEvent
// returns a non-nil error.
//
// Used by `internal/cli` (`outpost audit tail`). Uses an untimed `*http.Client`
// sharing the Unix-socket transport so followed streams stay open past the
// 10-second unary RPC timeout, and configures a 4 MiB line buffer matching
// `internal/audit`. Context cancellation (before dial or during streaming)
// returns `nil` so interactive tailing exits cleanly on `SIGINT`/`SIGTERM`.
func (c *Client) StreamAudit(
	ctx context.Context,
	lines int,
	follow bool,
	onEvent func(audit.Event) error,
) error {
	if c == nil || c.httpClient == nil {
		return errors.New("control client is nil")
	}
	if onEvent == nil {
		return errors.New("onEvent callback is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reqURL := fmt.Sprintf("http://outpost.local/v1/audit/tail?lines=%d&follow=%t", lines, follow)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}

	streamClient := &http.Client{
		Transport:     c.httpClient.Transport,
		CheckRedirect: noRedirects,
	}
	resp, err := streamClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf(
			"connect to daemon (%s): %w (is `outpost serve` running?)",
			c.socketPath,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readControlError(resp)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), maxAuditLineBytes)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("decode audit event: %w", err)
		}
		if err := onEvent(ev); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return scanner.Err()
}

// =============================================================================
// HTTP transport helpers
// =============================================================================

// do issues a bodyless RPC using defaultRPCTimeout and decodes JSON into out.
func (c *Client) do(method, path string, out any) error {
	return c.doJSON(method, path, nil, out)
}

// doJSON marshals body as JSON and issues an RPC using defaultRPCTimeout.
func (c *Client) doJSON(method, path string, body any, out any) error {
	return c.doJSONWithTimeout(method, path, body, out, defaultRPCTimeout)
}

// doJSONWithTimeout performs a bounded Unix HTTP request and drains trailing
// whitespace after decoding so HTTP/1.1 keep-alive connections can be reused.
func (c *Client) doJSONWithTimeout(
	method, path string,
	body any,
	out any,
	timeout time.Duration,
) error {
	_, err := c.doJSONWithHeaders(method, path, body, out, timeout)
	return err
}

// doJSONWithHeaders performs a bounded Unix HTTP request, returning response
// headers alongside any error.
func (c *Client) doJSONWithHeaders(
	method, path string,
	body any,
	out any,
	timeout time.Duration,
) (http.Header, error) {
	if c == nil || c.httpClient == nil {
		return nil, errors.New("control client is nil")
	}
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://outpost.local"+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf(
			"connect to daemon (%s): %w (is `outpost serve` running?)",
			c.socketPath,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, readControlError(resp)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return nil, err
		}
		// Drain trailing newline so net/http returns the conn to the pool.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.Header, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	return resp.Header, nil
}

// readControlError extracts the server JSON `"error"` field or falls back to
// an HTTP status error message.
func readControlError(resp *http.Response) error {
	var errBody map[string]string
	_ = json.NewDecoder(io.LimitReader(resp.Body, maxErrorBodyBytes)).Decode(&errBody)
	if msg := errBody["error"]; msg != "" {
		return errors.New(msg)
	}
	return fmt.Errorf("control plane returned HTTP %d", resp.StatusCode)
}
