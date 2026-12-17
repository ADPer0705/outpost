package sandbox

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
)

func sendRawProxyRequest(t *testing.T, sockPath, rawReq string) *http.Response {
	t.Helper()
	c, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("Dial unix: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, rawReq); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	return resp
}

func TestEgressProxy_DomainAndPortMatching(t *testing.T) {
	ep := &EgressProxy{
		allowedDomains: []string{
			"api.github.com",
			"*.example.com.",
			"pinned.example:8443",
			"  LOCALHOST ",
		},
	}

	allowed := []string{
		"api.github.com",
		"API.GITHUB.COM.",
		"sub.example.com",
		"deep.sub.example.com",
		"pinned.example",
		"localhost",
	}
	for _, h := range allowed {
		if !ep.isDomainAllowed(h) {
			t.Errorf("expected domain %q to be allowed", h)
		}
	}

	denied := []string{
		"",
		"   ",
		"github.com",
		"evil.github.com",
		"example.com",
		"notexample.com",
		"evil.com",
	}
	for _, h := range denied {
		if ep.isDomainAllowed(h) {
			t.Errorf("expected domain %q to be denied", h)
		}
	}

	// Unported HTTP rules only permit 80/443 (non-loopback) and reject :6379.
	if !ep.isTargetAllowed("api.github.com", "api.github.com:443", "80", "443") {
		t.Error("expected unported rule to allow HTTPS :443")
	}
	if ep.isTargetAllowed("api.github.com", "api.github.com:6379", "80", "443") {
		t.Error("expected unported rule to block HTTP :6379")
	}
	// Explicit host:port pins permit only that port for both HTTP and CONNECT.
	if !ep.isTargetAllowed("pinned.example", "pinned.example:8443", "443") {
		t.Error("expected pinned.example:8443 to allow CONNECT :8443")
	}
	if ep.isTargetAllowed("pinned.example", "pinned.example:443", "443") {
		t.Error("expected pinned.example:8443 to block CONNECT :443")
	}
	if ep.isTargetAllowed("pinned.example", "pinned.example:80", "80", "443") {
		t.Error("expected pinned.example:8443 to block HTTP :80")
	}

	if authoritiesMatch("example.com", "example.com:9999", "80") {
		t.Error("expected authoritiesMatch false on mismatched effective port")
	}
	if !authoritiesMatch("example.com", "example.com:80", "80") {
		t.Error("expected authoritiesMatch true when matching default port 80")
	}
	if !authoritiesMatch("example.com", "example.com:443", "443") {
		t.Error("expected authoritiesMatch true when matching default port 443")
	}
}

func TestEgressProxy_HTTPForwardingRedirectAndHostSmuggling(t *testing.T) {
	auditLog, err := audit.NewSignedLogger("", nil)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	defer auditLog.Close()

	_, subCh, unsub := auditLog.Subscribe(10)
	defer unsub()

	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			evilHits.Add(1)
			_, _ = w.Write([]byte("EVIL_REACHED"))
		},
	))
	defer evilSrv.Close()

	var allowedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			allowedHits.Add(1)
			if r.Header.Get("Proxy-Authorization") != "" ||
				r.Header.Get("Proxy-Connection") != "" {
				http.Error(w, "hop-by-hop leaked", http.StatusBadRequest)
				return
			}
			if r.URL.Path == "/redir" {
				http.Redirect(w, r, evilSrv.URL+"/pwn", http.StatusFound)
				return
			}
			body, _ := io.ReadAll(r.Body)
			_, _ = fmt.Fprintf(w, "%s:%s", r.Method, string(body))
		},
	))
	defer allowedSrv.Close()

	parsedAllowed, err := url.Parse(allowedSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	ep, err := StartEgressProxy(
		"http-test", []string{parsedAllowed.Hostname()}, true, auditLog,
	)
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer ep.Close()

	// 1. Plain POST strips hop-by-hop headers and closes downstream conn.
	postReq := fmt.Sprintf(
		"POST %s/submit HTTP/1.1\r\nHost: %s\r\n"+
			"Proxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\n"+
			"Content-Length: 5\r\n\r\nhello",
		allowedSrv.URL, parsedAllowed.Host,
	)
	resp := sendRawProxyRequest(t, ep.SocketPath(), postReq)
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(respBody) != "POST:hello" {
		t.Fatalf("POST failed: status=%d body=%q", resp.StatusCode, respBody)
	}
	if !resp.Close {
		t.Fatal("expected resp.Close=true (Connection: close)")
	}

	// 2. Redirect from allowlisted server must NOT be followed by proxy.
	redirReq := fmt.Sprintf(
		"GET %s/redir HTTP/1.1\r\nHost: %s\r\n\r\n",
		allowedSrv.URL, parsedAllowed.Host,
	)
	redirResp := sendRawProxyRequest(t, ep.SocketPath(), redirReq)
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 returned to client, got %d", redirResp.StatusCode)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("proxy followed redirect (%d hits)", evilHits.Load())
	}

	// 3. Relative-form request uses Host header.
	hitsBefore := allowedHits.Load()
	relEvilResp := sendRawProxyRequest(
		t, ep.SocketPath(), "GET /ok HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
	)
	relEvilResp.Body.Close()
	if relEvilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disallowed Host, got %d", relEvilResp.StatusCode)
	}
	if allowedHits.Load() != hitsBefore {
		t.Fatal("origin hit despite disallowed relative Host")
	}

	relOKReq := fmt.Sprintf("GET /ok HTTP/1.1\r\nHost: %s\r\n\r\n", parsedAllowed.Host)
	relOKResp := sendRawProxyRequest(t, ep.SocketPath(), relOKReq)
	relOKBody, _ := io.ReadAll(relOKResp.Body)
	relOKResp.Body.Close()
	if relOKResp.StatusCode != http.StatusOK || string(relOKBody) != "GET:" {
		t.Fatalf("relative Host failed: %d %q", relOKResp.StatusCode, relOKBody)
	}

	// 4. Disallowed scheme -> 403.
	ftpReq := fmt.Sprintf(
		"GET ftp://%s/file HTTP/1.1\r\nHost: %s\r\n\r\n",
		parsedAllowed.Host, parsedAllowed.Host,
	)
	ftpResp := sendRawProxyRequest(t, ep.SocketPath(), ftpReq)
	ftpResp.Body.Close()
	if ftpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on ftp scheme, got %d", ftpResp.StatusCode)
	}

	// 5. Disallowed domain -> 403 + audit DENY event.
	evilReq := "GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n"
	evilResp := sendRawProxyRequest(t, ep.SocketPath(), evilReq)
	evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed domain, got %d", evilResp.StatusCode)
	}

	var sawDeny bool
	deadline := time.After(2 * time.Second)
	for !sawDeny {
		select {
		case ev := <-subCh:
			if ev.Verdict == "DENY" && ev.Tool == "evil.example.com" {
				sawDeny = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for audit DENY event")
		}
	}
}

func TestEgressProxy_PortCapLargeBodyAndTunnel(t *testing.T) {
	largePayload := bytes.Repeat([]byte("A"), 96*1024)

	httpSrv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			_, _ = fmt.Fprintf(w, "%d", n)
		},
	))
	defer httpSrv.Close()
	parsed, _ := url.Parse(httpSrv.URL)

	// Cover HTTP port block, > 64 KiB header bomb, and > 64 KiB body.
	ep, err := StartEgressProxy(
		"cap-test",
		[]string{parsed.Hostname(), "api.github.com"},
		true,
		nil,
	)
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer ep.Close()

	// Unported domain with explicit non-default port 6379 is blocked pre-dial.
	badPortReq := "POST http://api.github.com:6379/ HTTP/1.1\r\nHost: api.github.com:6379\r\n\r\n"
	badPortResp := sendRawProxyRequest(t, ep.SocketPath(), badPortReq)
	badPortResp.Body.Close()
	if badPortResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on HTTP :6379, got %d", badPortResp.StatusCode)
	}

	// Oversized header (> 64 KiB) returns 431 Request Header Fields Too Large.
	bigHdr := strings.Repeat("X-Pad: 0123456789abcdef\r\n", 3200)
	bombReq := fmt.Sprintf(
		"GET %s/ HTTP/1.1\r\nHost: %s\r\n%s\r\n", httpSrv.URL, parsed.Host, bigHdr,
	)
	bombResp := sendRawProxyRequest(t, ep.SocketPath(), bombReq)
	bombResp.Body.Close()
	if bombResp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("expected 431 on oversized headers, got %d", bombResp.StatusCode)
	}

	// Oversized body (> 64 KiB) still forwards after header reader disarms.
	bodyReq := fmt.Sprintf(
		"POST %s/up HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s",
		httpSrv.URL, parsed.Host, len(largePayload), string(largePayload),
	)
	bodyResp := sendRawProxyRequest(t, ep.SocketPath(), bodyReq)
	gotLen, _ := io.ReadAll(bodyResp.Body)
	bodyResp.Body.Close()
	wantLen := fmt.Sprintf("%d", len(largePayload))
	if bodyResp.StatusCode != http.StatusOK || string(gotLen) != wantLen {
		t.Fatalf("large body failed: status=%d body=%q", bodyResp.StatusCode, gotLen)
	}

	// Large CONNECT tunnel payload (> 64 KiB) is not clipped by header cap.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	conn, err := net.Dial("unix", ep.SocketPath())
	if err != nil {
		t.Fatalf("Dial unix: %v", err)
	}
	defer conn.Close()
	addr := ln.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: err=%v resp=%+v", err, cResp)
	}
	go func() { _, _ = conn.Write(largePayload) }()
	echoed := make([]byte, len(largePayload))
	if _, err := io.ReadFull(br, echoed); err != nil {
		t.Fatalf("ReadFull tunnel: %v", err)
	}
	if !bytes.Equal(echoed, largePayload) {
		t.Fatal("large CONNECT tunnel payload corrupted")
	}
}

func TestEgressProxy_ConnectTunnelAndCloseCleanup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ep, err := StartEgressProxy("connect-test", []string{"127.0.0.1"}, true, nil)
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	tmpDir := ep.tmpDir

	// Disallowed CONNECT -> 403.
	cBad, err := net.Dial("unix", ep.SocketPath())
	if err != nil {
		t.Fatalf("Dial unix: %v", err)
	}
	badConnReq := "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n"
	_, _ = io.WriteString(cBad, badConnReq)
	respBad, err := http.ReadResponse(
		bufio.NewReader(cBad), &http.Request{Method: http.MethodConnect},
	)
	if err != nil {
		t.Fatalf("ReadResponse disallowed CONNECT: %v", err)
	}
	respBad.Body.Close()
	_ = cBad.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed CONNECT, got %d", respBad.StatusCode)
	}

	// Allowed CONNECT -> 200 + echo + Close() tears down active tunnel.
	cOK, err := net.Dial("unix", ep.SocketPath())
	if err != nil {
		t.Fatalf("Dial unix: %v", err)
	}
	defer cOK.Close()

	targetAddr := ln.Addr().String()
	_, _ = fmt.Fprintf(cOK, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	br := bufio.NewReader(cOK)
	respOK, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse allowed CONNECT: %v", err)
	}
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Connection Established, got %d", respOK.StatusCode)
	}

	if _, err := io.WriteString(cOK, "ping"); err != nil {
		t.Fatalf("WriteString over tunnel: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel echo got %q, err=%v", string(buf), err)
	}

	readErrCh := make(chan error, 1)
	go func() {
		one := make([]byte, 1)
		_, rErr := br.Read(one)
		readErrCh <- rErr
	}()

	if err := ep.Close(); err != nil {
		t.Fatalf("ep.Close() err=%v", err)
	}
	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected tunnel read error/EOF after Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active CONNECT tunnel did not close promptly")
	}

	if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected temp dir %s removed on Close(), err=%v", tmpDir, err)
	}
}

func TestEgressProxy_SaturationSSRFAndPermissions(t *testing.T) {
	var nilEP *EgressProxy
	if nilEP.SocketPath() != "" {
		t.Fatal("expected empty SocketPath on nil EgressProxy")
	}
	if err := nilEP.Close(); err != nil {
		t.Fatalf("expected nil Close() on nil EgressProxy, got %v", err)
	}

	auditLog, err := audit.NewSignedLogger("", nil)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	defer auditLog.Close()

	// allowLoopback: false must block 127.0.0.1 via SafeDialer SSRF guard.
	longName := strings.Repeat("upstream-with-very-long-name/", 6)
	ep, err := StartEgressProxy(longName, []string{"127.0.0.1"}, false, auditLog)
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer ep.Close()

	sockPath := ep.SocketPath()
	dirInfo, err := os.Stat(filepath.Dir(sockPath))
	if err != nil {
		t.Fatalf("Stat socket dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("socket dir perm = %o, want 0700", perm)
	}
	sockInfo, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat socket: %v", err)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perm = %o, want 0600", perm)
	}

	ssrfResp := sendRawProxyRequest(
		t, sockPath, "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
	)
	ssrfResp.Body.Close()
	if ssrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SSRF block when allowLoopback=false, got %d", ssrfResp.StatusCode)
	}

	// Fill connection semaphore to verify 503 Service Unavailable backpressure.
	for range egressMaxConns {
		ep.sem <- struct{}{}
	}
	satResp := sendRawProxyRequest(
		t, sockPath, "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
	)
	satResp.Body.Close()
	for range egressMaxConns {
		<-ep.sem
	}
	if satResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when saturated, got %d", satResp.StatusCode)
	}

	// Double Close() must be idempotent.
	if err := ep.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := ep.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
