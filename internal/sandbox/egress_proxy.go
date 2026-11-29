package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/transport"
)

const (
	egressReadHeaderTimeout = 15 * time.Second
	egressConnectDialTimout = 15 * time.Second
	egressHTTPTimeout       = 30 * time.Second
)

// EgressProxy listens on a host-side Unix domain socket bind-mounted inside a
// `--unshare-net` Bubblewrap sandbox at [ContainerEgressSockPath] and enforces
// an explicit domain allowlist plus [transport.SafeDialer] IP pinning for HTTP
// and HTTPS (`CONNECT`) outbound requests.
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
	mu          sync.Mutex
	closed      bool
	activeConns map[net.Conn]struct{}
	closeOnce   sync.Once
}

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
func StartEgressProxy(upstream string, allowedDomains []string, allowLoopback bool, auditLog *audit.Logger) (*EgressProxy, error) {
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
		DialContext: dialer.DialContext,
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
		activeConns: make(map[net.Conn]struct{}),
	}

	go ep.serve()
	return ep, nil
}

func sanitizeFilePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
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

// SocketPath returns the host filesystem path of the proxy's Unix socket, which
// [Manager.PrepareCommand] bind-mounts into `bwrap` at [ContainerEgressSockPath].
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

		for _, c := range conns {
			_ = c.Close()
		}
		if p.ln != nil {
			err = p.ln.Close()
		}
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

func (p *EgressProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.activeConns, c)
	p.mu.Unlock()
}

func (p *EgressProxy) serve() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(conn)
	}
}

func (p *EgressProxy) handleConn(client net.Conn) {
	if !p.trackConn(client) {
		return
	}
	defer func() {
		p.untrackConn(client)
		_ = client.Close()
	}()

	_ = client.SetReadDeadline(time.Now().Add(egressReadHeaderTimeout))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	defer req.Body.Close()

	targetHost, targetAddr := extractTarget(req)
	if targetHost == "" || !p.isDomainAllowed(targetHost) {
		p.recordDeny(targetHost, "domain not in sandbox.allowed_domains")
		writeProxyForbidden(client)
		return
	}

	if req.Method == http.MethodConnect {
		dialCtx, cancel := context.WithTimeout(context.Background(), egressConnectDialTimout)
		upstreamConn, err := p.dialer.DialContext(dialCtx, "tcp", targetAddr)
		cancel()
		if err != nil {
			p.recordDeny(targetHost, err.Error())
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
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
		return
	}

	scheme := ""
	if req.URL != nil {
		scheme = strings.ToLower(req.URL.Scheme)
	}
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		p.recordDeny(targetHost, fmt.Sprintf("disallowed url scheme %q", scheme))
		writeProxyForbidden(client)
		return
	}
	if req.Host != "" && req.URL != nil && req.URL.Host != "" {
		if normalizeHost(req.Host) != normalizeHost(req.URL.Host) {
			p.recordDeny(targetHost, "mismatched Host header and request URL")
			writeProxyForbidden(client)
			return
		}
	}

	// Plain HTTP proxy forwarding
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
		p.recordDeny(targetHost, err.Error())
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	resp.Header.Set("Connection", "close")
	_ = resp.Write(client)
}

func writeProxyForbidden(w io.Writer) {
	_, _ = io.WriteString(w, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 31\r\n\r\nblocked by outpost egress proxy")
}

var hopByHopHeaders = []string{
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

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func extractTarget(req *http.Request) (host string, addr string) {
	if req.Method == http.MethodConnect {
		addr = req.Host
		if addr == "" && req.URL != nil {
			addr = req.URL.Host
		}
		h, _, err := net.SplitHostPort(addr)
		if err != nil {
			h = strings.Trim(addr, "[]")
			addr = net.JoinHostPort(h, "443")
		}
		return strings.ToLower(h), addr
	}

	hostPort := req.Host
	if req.URL != nil && req.URL.Host != "" {
		hostPort = req.URL.Host
	}
	h, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		h = strings.Trim(hostPort, "[]")
		if req.URL != nil && req.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
		hostPort = net.JoinHostPort(h, port)
	}
	return strings.ToLower(h), hostPort
}

func (p *EgressProxy) isDomainAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, pat := range p.allowedDomains {
		pat = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pat), "."))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
			continue
		}
		if pat == h {
			return true
		}
	}
	return false
}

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
