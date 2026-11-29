package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/transport"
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
	socketPath     string
	allowedDomains []string
	dialer         *transport.SafeDialer
	httpTr         *http.Transport
	httpClient     *http.Client
	auditLog       *audit.Logger

	ln        net.Listener
	closeOnce sync.Once
}

// StartEgressProxy binds a `0o600` Unix domain socket and launches a background
// HTTP/`CONNECT` forward proxy for upstream constrained to allowedDomains.
//
// Called by [Manager.PrepareCommand] when `Sandbox.Network` and
// `Sandbox.AllowedDomains` are configured. When allowLoopback is true,
// [transport.NewSafeDialer] permits loopback targets (used for local tests).
// Denied requests are logged as `"DENY"` events to auditLog when non-nil.
// Callers must call [EgressProxy.Close] to stop the listener and remove the
// temporary socket.
func StartEgressProxy(upstream string, allowedDomains []string, allowLoopback bool, auditLog *audit.Logger) (*EgressProxy, error) {
	safeName := sanitizeFilePart(upstream)
	tmpFile, err := os.CreateTemp("", fmt.Sprintf("outpost-egress-%s-*.sock", safeName))
	if err != nil {
		return nil, err
	}
	sockPath := tmpFile.Name()
	_ = tmpFile.Close()
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen egress proxy unix socket: %w", err)
	}
	_ = os.Chmod(sockPath, 0o600)

	dialer := transport.NewSafeDialer(allowLoopback)
	httpTr := &http.Transport{
		DialContext: dialer.DialContext,
	}
	ep := &EgressProxy{
		upstream:       upstream,
		socketPath:     sockPath,
		allowedDomains: append([]string(nil), allowedDomains...),
		dialer:         dialer,
		httpTr:         httpTr,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: httpTr,
		},
		auditLog: auditLog,
		ln:       ln,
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
func (p *EgressProxy) SocketPath() string { return p.socketPath }

// Close stops accepting new proxy connections, closes idle outbound HTTP
// connections, and deletes the host Unix socket file. Safe to call multiple
// times (`sync.Once`).
//
// Invoked by the cleanup callback returned from [Manager.PrepareCommand].
func (p *EgressProxy) Close() error {
	var err error
	p.closeOnce.Do(func() {
		err = p.ln.Close()
		if p.httpTr != nil {
			p.httpTr.CloseIdleConnections()
		}
		_ = os.Remove(p.socketPath)
	})
	return err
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
	defer client.Close()
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	targetHost, targetAddr := extractTarget(req)
	if targetHost == "" || !p.isDomainAllowed(targetHost) {
		p.recordDeny(targetHost, "domain not in sandbox.allowed_domains")
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 31\r\n\r\nblocked by outpost egress proxy")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if req.Method == http.MethodConnect {
		upstreamConn, err := p.dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			p.recordDeny(targetHost, err.Error())
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstreamConn.Close()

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

	// Plain HTTP proxy forwarding
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = req.Host
	}
	resp, err := p.httpClient.Do(outReq)
	if err != nil {
		p.recordDeny(targetHost, err.Error())
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(client)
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
	p.auditLog.Record(audit.Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "egress",
		ClientID:  "sandbox:" + p.upstream,
		Method:    "egress/connect",
		Upstream:  p.upstream,
		Tool:      filepath.Clean(host),
		Verdict:   "DENY",
		Reason:    reason,
	})
}
