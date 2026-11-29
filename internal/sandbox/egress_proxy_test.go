package sandbox

import (
	"bufio"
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

func TestEgressProxy_DomainMatching(t *testing.T) {
	ep := &EgressProxy{
		allowedDomains: []string{"api.github.com", "*.example.com.", "  LOCALHOST "},
	}

	allowed := []string{
		"api.github.com",
		"API.GITHUB.COM.",
		"sub.example.com",
		"deep.sub.example.com",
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
}

func TestEgressProxy_HTTPForwardingRedirectAndHostSmuggling(t *testing.T) {
	auditLog, err := audit.NewSignedLogger("", "", nil)
	if err != nil {
		t.Fatalf("NewSignedLogger: %v", err)
	}
	defer auditLog.Close()

	_, subCh, unsub := auditLog.Subscribe(10)
	defer unsub()

	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = w.Write([]byte("EVIL_REACHED"))
	}))
	defer evilSrv.Close()

	var allowedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			http.Error(w, "hop-by-hop proxy header leaked", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, evilSrv.URL+"/pwn", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "%s:%s", r.Method, string(body))
	}))
	defer allowedSrv.Close()

	parsedAllowed, err := url.Parse(allowedSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	ep, err := StartEgressProxy("http-test", []string{parsedAllowed.Hostname()}, true, auditLog)
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer ep.Close()

	sendRaw := func(rawReq string) *http.Response {
		t.Helper()
		c, err := net.Dial("unix", ep.SocketPath())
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

	// 1. Plain HTTP POST with hop-by-hop Proxy-* headers stripped and Connection: close returned.
	postReq := fmt.Sprintf(
		"POST %s/submit HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\nContent-Length: 5\r\n\r\nhello",
		allowedSrv.URL, parsedAllowed.Host,
	)
	resp := sendRaw(postReq)
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(respBody) != "POST:hello" {
		t.Fatalf("POST forwarding failed: status=%d body=%q", resp.StatusCode, string(respBody))
	}
	if !resp.Close {
		t.Fatalf("expected resp.Close=true (Connection: close)")
	}

	// 2. Redirect from allowlisted server must NOT be followed by the proxy.
	redirReq := fmt.Sprintf("GET %s/redir HTTP/1.1\r\nHost: %s\r\n\r\n", allowedSrv.URL, parsedAllowed.Host)
	redirResp := sendRaw(redirReq)
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 passed back to client, got %d", redirResp.StatusCode)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("proxy followed redirect to evil server (%d hits)", evilHits.Load())
	}

	// 3. Relative-form request uses Host header: disallowed Host -> 403, allowed Host -> 200.
	hitsBefore := allowedHits.Load()
	relEvilReq := "GET /ok HTTP/1.1\r\nHost: evil.example.com\r\n\r\n"
	relEvilResp := sendRaw(relEvilReq)
	relEvilResp.Body.Close()
	if relEvilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disallowed relative Host, got %d", relEvilResp.StatusCode)
	}
	if allowedHits.Load() != hitsBefore {
		t.Fatalf("origin server hit despite disallowed relative Host")
	}

	relOKReq := fmt.Sprintf("GET /ok HTTP/1.1\r\nHost: %s\r\n\r\n", parsedAllowed.Host)
	relOKResp := sendRaw(relOKReq)
	relOKBody, _ := io.ReadAll(relOKResp.Body)
	relOKResp.Body.Close()
	if relOKResp.StatusCode != http.StatusOK || string(relOKBody) != "GET:" {
		t.Fatalf("expected 200 on allowed relative Host, got status=%d body=%q", relOKResp.StatusCode, string(relOKBody))
	}

	// 4. Disallowed scheme -> 403.
	ftpReq := fmt.Sprintf("GET ftp://%s/file HTTP/1.1\r\nHost: %s\r\n\r\n", parsedAllowed.Host, parsedAllowed.Host)
	ftpResp := sendRaw(ftpReq)
	ftpResp.Body.Close()
	if ftpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on ftp scheme, got %d", ftpResp.StatusCode)
	}

	// 5. Disallowed domain -> 403 + audit DENY event.
	evilReq := "GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n"
	evilResp := sendRaw(evilReq)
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

func TestEgressProxy_ConnectTunnelAndCloseCleanup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// Simple echo server for CONNECT tunnel verification.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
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
	_, _ = io.WriteString(cBad, "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
	respBad, err := http.ReadResponse(bufio.NewReader(cBad), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse disallowed CONNECT: %v", err)
	}
	respBad.Body.Close()
	_ = cBad.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed CONNECT, got %d", respBad.StatusCode)
	}

	// Allowed CONNECT tunnel -> 200 + bidirectional echo + Close() tears down tunnel.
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
			t.Fatal("expected tunnel read error/EOF after EgressProxy.Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active CONNECT tunnel did not close promptly on EgressProxy.Close()")
	}

	if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected temp dir %s removed on Close(), stat err=%v", tmpDir, err)
	}
}

func TestEgressProxy_SocketPermissionsLongNameAndNilSafety(t *testing.T) {
	var nilEP *EgressProxy
	if nilEP.SocketPath() != "" {
		t.Fatalf("expected empty SocketPath on nil EgressProxy")
	}
	if err := nilEP.Close(); err != nil {
		t.Fatalf("expected nil Close() on nil EgressProxy, got %v", err)
	}

	longName := strings.Repeat("upstream-with-very-long-name/", 6)
	ep, err := StartEgressProxy(longName, []string{"example.com"}, false, nil)
	if err != nil {
		t.Fatalf("StartEgressProxy with long name failed: %v", err)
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

	// Double Close() must be idempotent.
	if err := ep.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := ep.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
