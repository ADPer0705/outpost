package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/transport"
)

// =============================================================================
// Types & constants
// =============================================================================

// Default proxy timeouts, concurrency bounds, and header size limits.
const (
	egressReadHeaderTimeout  = 15 * time.Second
	egressConnectDialTimeout = 15 * time.Second
	egressHTTPTimeout        = 30 * time.Second
	egressIdleConnTimeout    = 30 * time.Second
	egressTLSHandshake       = 10 * time.Second
	egressMaxIdleConns       = 32
	egressMaxConns           = 128
	maxProxyHeaderBytes      = 64 * 1024
)

// Proxy sentinel errors and hop-by-hop headers stripped before forwarding.
var (
	// errProxyHeaderTooLarge signals that request headers exceeded 64 KiB.
	errProxyHeaderTooLarge = errors.New("proxy request headers exceed limit")

	// hopByHopHeaders lists per-hop HTTP headers removed prior to forwarding.
	hopByHopHeaders = []string{
		"Connection",
		"Proxy-Connection",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Keep-Alive",
		"TE",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	}
)

// EgressProxy listens on a host-side Unix domain socket bind-mounted inside a
// `--unshare-net` Bubblewrap sandbox at [ContainerEgressSockPath] and enforces
// an explicit domain/port allowlist plus [transport.SafeDialer] IP pinning for
// HTTP and HTTPS (`CONNECT`) outbound requests.
//
// Started by [Manager.PrepareCommand] when `Sandbox.Network` is true and
// `Sandbox.AllowedDomains` is non-empty, and closed when the upstream transport
// stops.
type EgressProxy struct {
	upstream       string
	tmpDir         string
	socketPath     string
	allowedDomains []string
	dialer         *transport.SafeDialer
	httpTr         *http.Transport
	httpClient     *http.Client
	auditLog       *audit.Logger

	ln          net.Listener
	sem         chan struct{}
	serveDone   chan struct{}
	connWG      sync.WaitGroup
	mu          sync.Mutex
	closed      bool
	activeConns map[net.Conn]struct{}
	closeOnce   sync.Once
}

// headerLimitReader caps bytes read during HTTP header parsing and disarms once
// `http.ReadRequest` returns so bodies and CONNECT tunnels stay unbounded.
type headerLimitReader struct {
	r         io.Reader
	remaining int64
	armed     bool
}

// Read delegates to r and enforces maxProxyHeaderBytes while armed.
func (h *headerLimitReader) Read(p []byte) (int, error) {
	if !h.armed {
		return h.r.Read(p)
	}
	if h.remaining <= 0 {
		return 0, errProxyHeaderTooLarge
	}
	if int64(len(p)) > h.remaining {
		p = p[:h.remaining]
	}
	n, err := h.r.Read(p)
	h.remaining -= int64(n)
	return n, err
}

// =============================================================================
// Lifecycle
// =============================================================================

// StartEgressProxy creates an atomic `0o700` temporary directory containing a
// `0o600` Unix domain socket (`egress.sock`) and launches a background
// HTTP/`CONNECT` forward proxy for upstream constrained to allowedDomains.
//
// Called by [Manager.PrepareCommand] when `Sandbox.Network` and
// `Sandbox.AllowedDomains` are configured. When allowLoopback is true,
// [transport.NewSafeDialer] permits loopback targets (used for local tests).
// Plain HTTP redirects are disabled (`http.ErrUseLastResponse`) so allowlisted
// endpoints cannot redirect traffic to disallowed domains. Denied requests are
// logged as `"DENY"` events to auditLog when non-nil. Callers must invoke
// [EgressProxy.Close] to tear down active connections and delete the
// temporary directory.
func StartEgressProxy(
	upstream string,
	allowedDomains []string,
	allowLoopback bool,
	auditLog *audit.Logger,
) (*EgressProxy, error) {
	safeName := sanitizeFilePart(upstream)
	if len(safeName) > 24 {
		safeName = safeName[:24]
	}
	tmpDir, err := os.MkdirTemp("", fmt.Sprintf("outpost-egress-%s-*", safeName))
	if err != nil {
		return nil, fmt.Errorf("create egress proxy dir: %w", err)
	}
	sockPath := filepath.Join(tmpDir, "egress.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("listen egress proxy unix socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("chmod egress proxy unix socket: %w", err)
	}

	dialer := transport.NewSafeDialer(allowLoopback)
	httpTr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   egressTLSHandshake,
		IdleConnTimeout:       egressIdleConnTimeout,
		ResponseHeaderTimeout: egressHTTPTimeout,
		MaxIdleConns:          egressMaxIdleConns,
	}
	ep := &EgressProxy{
		upstream:       upstream,
		tmpDir:         tmpDir,
		socketPath:     sockPath,
		allowedDomains: append([]string(nil), allowedDomains...),
		dialer:         dialer,
		httpTr:         httpTr,
		httpClient: &http.Client{
			Timeout:   egressHTTPTimeout,
			Transport: httpTr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		auditLog:    auditLog,
		ln:          ln,
		sem:         make(chan struct{}, egressMaxConns),
		serveDone:   make(chan struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}

	go ep.serve()
	return ep, nil
}

// SocketPath returns the host filesystem path of the proxy's Unix socket,
// which [Manager.PrepareCommand] bind-mounts at [ContainerEgressSockPath].
// Returns an empty string on a nil receiver.
func (p *EgressProxy) SocketPath() string {
	if p == nil {
		return ""
	}
	return p.socketPath
}

// Close stops accepting new proxy connections, closes all active client and
// upstream tunnel connections, closes idle outbound HTTP connections, and
// deletes the host temporary socket directory. Safe to call on a nil receiver
// or multiple times (`sync.Once`).
//
// Invoked by the cleanup callback returned from [Manager.PrepareCommand].
func (p *EgressProxy) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		conns := make([]net.Conn, 0, len(p.activeConns))
		for c := range p.activeConns {
			conns = append(conns, c)
		}
		clear(p.activeConns)
		p.mu.Unlock()

		if p.ln != nil {
			err = p.ln.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if p.serveDone != nil {
			<-p.serveDone
		}
		p.connWG.Wait()
		if p.httpTr != nil {
			p.httpTr.CloseIdleConnections()
		}
		if p.tmpDir != "" {
			_ = os.RemoveAll(p.tmpDir)
		} else if p.socketPath != "" {
			_ = os.Remove(p.socketPath)
		}
	})
	return err
}

// =============================================================================
// Connection & request handling
// =============================================================================

// trackConn registers c as active unless the proxy is already closed.
func (p *EgressProxy) trackConn(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = c.Close()
		return false
	}
	if p.activeConns == nil {
		p.activeConns = make(map[net.Conn]struct{})
	}
	p.activeConns[c] = struct{}{}
	return true
}

// untrackConn removes c from the active connection set.
func (p *EgressProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.activeConns, c)
	p.mu.Unlock()
}

// serve accepts UDS connections up to egressMaxConns and dispatches handlers.
func (p *EgressProxy) serve() {
	if p.serveDone != nil {
		defer close(p.serveDone)
	}
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		select {
		case p.sem <- struct{}{}:
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = io.WriteString(
				conn,
				"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n",
			)
			_ = conn.Close()
			continue
		}
		p.connWG.Add(1)
		go func(c net.Conn) {
			defer p.connWG.Done()
			defer func() { <-p.sem }()
			p.handleConn(c)
		}(conn)
	}
}

// handleConn parses and authorizes one proxy request before routing HTTP or
// CONNECT tunneling.
func (p *EgressProxy) handleConn(client net.Conn) {
	if !p.trackConn(client) {
		return
	}
	defer func() {
		p.untrackConn(client)
		_ = client.Close()
	}()

	_ = client.SetReadDeadline(time.Now().Add(egressReadHeaderTimeout))
	hr := &headerLimitReader{
		r:         client,
		remaining: maxProxyHeaderBytes,
		armed:     true,
	}
	br := bufio.NewReader(hr)
	req, err := http.ReadRequest(br)
	hr.armed = false
	if err != nil {
		if errors.Is(err, errProxyHeaderTooLarge) {
			p.recordDeny("", "proxy request headers exceed 64 KiB limit")
			writeProxyHeaderTooLarge(client)
		}
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	defer req.Body.Close()

	targetHost, targetAddr, scheme := extractTarget(req)
	defaultPort := "80"
	if scheme == "https" || req.Method == http.MethodConnect {
		defaultPort = "443"
	}
	if req.Host != "" && req.URL != nil && req.URL.Host != "" {
		if !authoritiesMatch(req.Host, req.URL.Host, defaultPort) {
			p.recordDeny(targetHost, "mismatched Host header and request URL")
			writeProxyForbidden(client)
			return
		}
	}
	if targetHost == "" || !p.isDomainAllowed(targetHost) {
		p.recordDeny(targetHost, "domain not in sandbox.allowed_domains")
		writeProxyForbidden(client)
		return
	}

	if req.Method == http.MethodConnect {
		p.handleConnect(client, br, targetHost, targetAddr)
		return
	}
	p.handleHTTP(client, req, targetHost, targetAddr, scheme)
}

// handleConnect validates the target port, dials the upstream host via
// [transport.SafeDialer], and tunnels raw bytes until either side closes.
func (p *EgressProxy) handleConnect(
	client net.Conn,
	br *bufio.Reader,
	targetHost, targetAddr string,
) {
	if !p.isTargetAllowed(targetHost, targetAddr, "443") {
		p.recordDeny(
			targetHost,
			fmt.Sprintf("CONNECT port to %s not allowed", targetAddr),
		)
		writeProxyForbidden(client)
		return
	}
	dialCtx, cancel := context.WithTimeout(
		context.Background(), egressConnectDialTimeout,
	)
	upstreamConn, err := p.dialer.DialContext(dialCtx, "tcp", targetAddr)
	cancel()
	if err != nil {
		if errors.Is(err, transport.ErrSSRFBlocked) {
			p.recordDeny(targetHost, err.Error())
			writeProxyForbidden(client)
		} else {
			writeProxyBadGateway(client)
		}
		return
	}
	if !p.trackConn(upstreamConn) {
		return
	}
	defer func() {
		p.untrackConn(upstreamConn)
		_ = upstreamConn.Close()
	}()

	_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, br)
		closeWrite(upstreamConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstreamConn)
		closeWrite(client)
	}()
	wg.Wait()
}

// handleHTTP validates scheme and port, strips hop-by-hop headers, forwards
// the HTTP request, and relays the upstream response to client.
func (p *EgressProxy) handleHTTP(
	client net.Conn,
	req *http.Request,
	targetHost, targetAddr, scheme string,
) {
	if scheme != "http" && scheme != "https" {
		p.recordDeny(targetHost, fmt.Sprintf("disallowed url scheme %q", scheme))
		writeProxyForbidden(client)
		return
	}
	if !p.isTargetAllowed(targetHost, targetAddr, "80", "443") {
		p.recordDeny(
			targetHost,
			fmt.Sprintf("HTTP port to %s not allowed", targetAddr),
		)
		writeProxyForbidden(client)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), egressHTTPTimeout)
	defer cancel()

	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = scheme
	if outReq.URL.Host == "" {
		outReq.URL.Host = req.Host
	}
	outReq.Host = outReq.URL.Host
	stripHopByHopHeaders(outReq.Header)

	resp, err := p.httpClient.Do(outReq)
	if err != nil {
		if errors.Is(err, transport.ErrSSRFBlocked) {
			p.recordDeny(targetHost, err.Error())
			writeProxyForbidden(client)
		} else {
			writeProxyBadGateway(client)
		}
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	resp.Header.Set("Connection", "close")
	_ = resp.Write(client)
}

// =============================================================================
// Target & allowlist matching
// =============================================================================

// extractTarget resolves the normalized target host, `host:port`, and lowercase
// scheme from req.
func extractTarget(req *http.Request) (host, addr, scheme string) {
	if req.URL != nil && strings.TrimSpace(req.URL.Scheme) != "" {
		scheme = strings.ToLower(strings.TrimSpace(req.URL.Scheme))
	} else {
		scheme = "http"
	}

	hostPort := req.Host
	if req.URL != nil && req.URL.Host != "" {
		hostPort = req.URL.Host
	}
	hostPort = strings.TrimSpace(hostPort)

	h, port, err := net.SplitHostPort(hostPort)
	if err != nil || strings.TrimSpace(port) == "" {
		h = normalizeHost(hostPort)
		if req.Method == http.MethodConnect || scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		h = normalizeHost(h)
		port = strings.TrimSpace(port)
	}
	if h == "" {
		return "", "", scheme
	}
	return h, net.JoinHostPort(h, port), scheme
}

// normalizeHost extracts a lowercase hostname without port, brackets, or dots.
func normalizeHost(hostPort string) string {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return ""
	}
	h, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		h = strings.Trim(hostPort, "[]")
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// effectivePort returns the explicit port of hostPort or falls back to
// defaultPort when omitted.
func effectivePort(hostPort, defaultPort string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(hostPort))
	if err == nil && strings.TrimSpace(port) != "" {
		return strings.TrimSpace(port)
	}
	return defaultPort
}

// authoritiesMatch reports whether two HTTP authorities agree on host and port.
func authoritiesMatch(a, b, defaultPort string) bool {
	if normalizeHost(a) != normalizeHost(b) {
		return false
	}
	return effectivePort(a, defaultPort) == effectivePort(b, defaultPort)
}

// matchDomainPattern reports whether normalized host matches an exact host or
// `*.domain` wildcard rule (`*.example.com` does not match bare `example.com`).
func matchDomainPattern(host, patHost string) bool {
	if patHost == "" {
		return false
	}
	if strings.HasPrefix(patHost, "*.") {
		suffix := patHost[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return patHost == host
}

// splitDomainRule parses a `host` or `host:port` allowlist rule.
func splitDomainRule(raw string) (hostPattern, port string) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		cleanH := strings.TrimSuffix(strings.Trim(h, "[]"), ".")
		return cleanH, strings.TrimSpace(p)
	}
	return strings.TrimSuffix(strings.Trim(trimmed, "[]"), "."), ""
}

// isDomainAllowed reports whether host matches any configured allowlist domain.
func (p *EgressProxy) isDomainAllowed(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, pat := range p.allowedDomains {
		patHost, _ := splitDomainRule(pat)
		if matchDomainPattern(h, patHost) {
			return true
		}
	}
	return false
}

// isTargetAllowed checks domain and port rules against allowedDomains.
func (p *EgressProxy) isTargetAllowed(
	targetHost, targetAddr string,
	defaultPorts ...string,
) bool {
	h := normalizeHost(targetHost)
	if h == "" {
		return false
	}
	_, port, err := net.SplitHostPort(targetAddr)
	if (err != nil || port == "") && len(defaultPorts) > 0 {
		port = defaultPorts[0]
	}

	var matchedUnported bool
	for _, pat := range p.allowedDomains {
		patHost, patPort := splitDomainRule(pat)
		if !matchDomainPattern(h, patHost) {
			continue
		}
		if patPort != "" {
			if patPort == port {
				return true
			}
			continue
		}
		matchedUnported = true
	}
	if !matchedUnported {
		return false
	}
	if slices.Contains(defaultPorts, port) {
		return true
	}
	return p.dialer != nil && p.dialer.AllowLoopback && isEgressLoopbackHost(h)
}

// isEgressLoopbackHost reports whether normalized host refers to loopback.
func isEgressLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// =============================================================================
// HTTP helpers & audit
// =============================================================================

// sanitizeFilePart replaces non-alphanumeric characters for safe temp names.
func sanitizeFilePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		isAZ := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isNum := r >= '0' && r <= '9'
		if isAZ || isNum || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "upstream"
	}
	return b.String()
}

// stripHopByHopHeaders deletes Connection-listed and standard proxy headers.
func stripHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := textproto.TrimString(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

// writeProxyForbidden writes a fixed HTTP 403 proxy denial response.
func writeProxyForbidden(w io.Writer) {
	_, _ = io.WriteString(
		w,
		"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n"+
			"Content-Length: 31\r\n\r\nblocked by outpost egress proxy",
	)
}

// writeProxyBadGateway writes an HTTP 502 response when upstream dialing fails.
func writeProxyBadGateway(w io.Writer) {
	_, _ = io.WriteString(
		w,
		"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
	)
}

// writeProxyHeaderTooLarge writes an HTTP 431 response on oversized headers.
func writeProxyHeaderTooLarge(w io.Writer) {
	_, _ = io.WriteString(
		w,
		"HTTP/1.1 431 Request Header Fields Too Large\r\n"+
			"Connection: close\r\n\r\n",
	)
}

// recordDeny emits an audit DENY event when auditLog is configured.
func (p *EgressProxy) recordDeny(host, reason string) {
	if p.auditLog == nil {
		return
	}
	tool := strings.TrimSpace(host)
	if tool == "" {
		tool = "<empty>"
	}
	p.auditLog.Record(audit.Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "egress",
		ClientID:  "sandbox:" + p.upstream,
		Method:    "egress/connect",
		Upstream:  p.upstream,
		Tool:      tool,
		Verdict:   "DENY",
		Reason:    reason,
	})
}
