package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/compiler"
)

type fakeController struct {
	mu sync.Mutex

	status         DaemonStatus
	upstreams      []UpstreamStatus
	startErr       error
	stopErr        error
	restartErr     error
	reloadErr      error
	tofuPins       []TOFUPin
	approveTOFUErr error
	revokeTOFUErr  error
	resetTOFUErr   error
	approvals      []PendingApprovalView
	decideErr      error
	sessions       []SessionView
	resetSessErr   error

	actions []string
	tofuOps []string
	decides []string
	resets  []string

	auditHistory   []audit.Event
	auditStream    chan audit.Event
	nilAuditUnsub  bool
	nilAuditStream bool
	lastLines      int
	unsubCount     int
	subscribeHook  func()
}

func (f *fakeController) Status() DaemonStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeController) Upstreams() []UpstreamStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upstreams == nil {
		return nil
	}
	out := make([]UpstreamStatus, len(f.upstreams))
	copy(out, f.upstreams)
	return out
}

func (f *fakeController) StartUpstream(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "start:"+name)
	return f.startErr
}

func (f *fakeController) StopUpstream(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "stop:"+name)
	return f.stopErr
}

func (f *fakeController) RestartUpstream(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "restart:"+name)
	return f.restartErr
}

func (f *fakeController) Reload() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reloadErr
}

func (f *fakeController) SubscribeAudit(
	lines int,
) ([]audit.Event, <-chan audit.Event, func()) {
	f.mu.Lock()
	f.lastLines = lines
	var hist []audit.Event
	if lines > 0 && len(f.auditHistory) > 0 {
		start := len(f.auditHistory) - lines
		if start < 0 {
			start = 0
		}
		hist = append([]audit.Event(nil), f.auditHistory[start:]...)
	}
	stream := f.auditStream
	nilStream := f.nilAuditStream
	nilUnsub := f.nilAuditUnsub
	hook := f.subscribeHook
	f.mu.Unlock()

	if hook != nil {
		hook()
	}

	var ch <-chan audit.Event
	if !nilStream {
		ch = stream
	}
	var unsub func()
	if !nilUnsub {
		unsub = func() {
			f.mu.Lock()
			f.unsubCount++
			f.mu.Unlock()
		}
	}
	return hist, ch, unsub
}

func (f *fakeController) ListTOFU() []TOFUPin {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tofuPins == nil {
		return nil
	}
	out := make([]TOFUPin, len(f.tofuPins))
	copy(out, f.tofuPins)
	return out
}

func (f *fakeController) ApproveTOFU(qualifiedTool string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tofuOps = append(f.tofuOps, "approve:"+qualifiedTool)
	return f.approveTOFUErr
}

func (f *fakeController) RevokeTOFU(qualifiedTool string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tofuOps = append(f.tofuOps, "revoke:"+qualifiedTool)
	return f.revokeTOFUErr
}

func (f *fakeController) ResetTOFU(upstream string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tofuOps = append(f.tofuOps, "reset:"+upstream)
	return f.resetTOFUErr
}

func (f *fakeController) ListApprovals() []PendingApprovalView {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.approvals == nil {
		return nil
	}
	out := make([]PendingApprovalView, len(f.approvals))
	copy(out, f.approvals)
	return out
}

func (f *fakeController) DecideApproval(
	id string,
	approve bool,
	otp, reason string,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry := fmt.Sprintf("%s:%t:%s:%s", id, approve, otp, reason)
	f.decides = append(f.decides, entry)
	return f.decideErr
}

func (f *fakeController) ListSessions() []SessionView {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sessions == nil {
		return nil
	}
	out := make([]SessionView, len(f.sessions))
	copy(out, f.sessions)
	return out
}

func (f *fakeController) ResetSession(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets = append(f.resets, id)
	return f.resetSessErr
}

func newTestSocketPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod temp dir: %v", err)
	}
	p := filepath.Join(dir, "a.sock")
	if len(p) < 95 {
		return p
	}
	shortDir, err := os.MkdirTemp("", "ctl-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(shortDir, 0o700); err != nil {
		t.Fatalf("Chmod short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	return filepath.Join(shortDir, "a.sock")
}

func startTestServer(t *testing.T, ctrl Controller) (*Server, *Client, string) {
	t.Helper()
	sock := newTestSocketPath(t)
	srv := NewServer(sock, ctrl)
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start() failed: %v", err)
	}
	client := NewClient(sock)
	t.Cleanup(func() {
		client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, client, sock
}

func newRawUnixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
		CheckRedirect: noRedirects,
		Timeout:       5 * time.Second,
	}
}

func rawUnixDo(
	t *testing.T,
	socketPath, method, path string,
	body []byte,
) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://outpost.local"+path, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := newRawUnixHTTPClient(socketPath)
	defer c.CloseIdleConnections()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp.StatusCode, raw
}

func TestServer_RoutesValidationAndNilSlices(t *testing.T) {
	ctrl := &fakeController{
		status: DaemonStatus{Version: "1.2.3", PID: 4242},
	}
	_, _, sock := startTestServer(t, ctrl)

	// Nil slices serialize as [] rather than null.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/v1/upstreams", "[]"},
		{"/v1/tofu", "[]"},
		{"/v1/approvals", "[]"},
		{"/v1/sessions", "[]"},
	} {
		code, body := rawUnixDo(t, sock, http.MethodGet, tc.path, nil)
		if code != http.StatusOK || strings.TrimSpace(string(body)) != tc.want {
			t.Fatalf("GET %s: status=%d body=%q", tc.path, code, body)
		}
	}
	code, stBody := rawUnixDo(t, sock, http.MethodGet, "/v1/status", nil)
	if code != http.StatusOK || !strings.Contains(string(stBody), `"upstreams":[]`) {
		t.Fatalf("GET /v1/status nil upstreams: status=%d body=%q", code, stBody)
	}

	// Blank path parameters rejected with 400.
	for _, path := range []string{
		"/v1/upstreams/%20/start",
		"/v1/approvals/%20/decide",
		"/v1/sessions/%20/reset",
	} {
		code, _ := rawUnixDo(t, sock, http.MethodPost, path, []byte(`{"approve":true}`))
		if code != http.StatusBadRequest {
			t.Fatalf("POST %s: status=%d, want 400", path, code)
		}
	}

	// Reload HTTP 500 on error.
	ctrl.mu.Lock()
	ctrl.reloadErr = errors.New("reload failed")
	ctrl.mu.Unlock()
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/reload", nil); code != 500 {
		t.Fatalf("POST /v1/reload error status=%d, want 500", code)
	}

	// TOFU validation, trailing data, bad JSON, and oversized payload.
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/reset", nil); code != 200 {
		t.Fatalf("POST /v1/tofu/reset empty body: status=%d", code)
	}
	code, b := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", []byte(`{}`))
	if code != http.StatusBadRequest || !strings.Contains(string(b), "tool is required") {
		t.Fatalf("POST /v1/tofu/approve empty tool: status=%d body=%q", code, b)
	}
	code, b = rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/bogus", nil)
	if code != http.StatusBadRequest || !strings.Contains(string(b), "unknown tofu action") {
		t.Fatalf("POST /v1/tofu/bogus: status=%d body=%q", code, b)
	}
	code, b = rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", []byte(`{"tool":"a"}{"x":1}`))
	if code != http.StatusBadRequest || !strings.Contains(string(b), "trailing data") {
		t.Fatalf("trailing JSON status=%d body=%q", code, b)
	}
	code, _ = rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", []byte(`{bad`))
	if code != http.StatusBadRequest {
		t.Fatalf("bad JSON status=%d, want 400", code)
	}
	huge := []byte(`{"tool":"` + strings.Repeat("a", maxControlBodyBytes+100) + `"}`)
	code, _ = rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", huge)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized TOFU status=%d, want 413", code)
	}

	// Approval decide bad JSON & oversized payload.
	code, _ = rawUnixDo(t, sock, http.MethodPost, "/v1/approvals/apr_1/decide", []byte(`{bad`))
	if code != http.StatusBadRequest {
		t.Fatalf("bad JSON decide status=%d, want 400", code)
	}
	hugeDecide := []byte(`{"reason":"` + strings.Repeat("r", maxControlBodyBytes+100) + `"}`)
	code, _ = rawUnixDo(t, sock, http.MethodPost, "/v1/approvals/apr_1/decide", hugeDecide)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized decide status=%d, want 413", code)
	}

	// ResetSession maps unavailable -> 503 and missing -> 404.
	ctrl.mu.Lock()
	ctrl.resetSessErr = errors.New("session manager unavailable")
	ctrl.mu.Unlock()
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/sessions/s1/reset", nil); code != 503 {
		t.Fatalf("unavailable reset status=%d, want 503", code)
	}
	ctrl.mu.Lock()
	ctrl.resetSessErr = errors.New(`session "s1" not found`)
	ctrl.mu.Unlock()
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/sessions/s1/reset", nil); code != 404 {
		t.Fatalf("missing session reset status=%d, want 404", code)
	}

	// Direct nil r.Body handling in decodeJSONBody.
	var dst TOFUActionRequest
	stCode, _ := decodeJSONBody(httptest.NewRecorder(), &http.Request{}, &dst, true)
	if stCode != 0 {
		t.Fatalf("decodeJSONBody(nil, allowEmpty=true) = %d, want 0", stCode)
	}
	stCode, _ = decodeJSONBody(httptest.NewRecorder(), &http.Request{}, &dst, false)
	if stCode != http.StatusBadRequest {
		t.Fatalf("decodeJSONBody(nil, allowEmpty=false) = %d, want 400", stCode)
	}
}

func TestServer_AuditTailValidationAndShutdown(t *testing.T) {
	subscribed := make(chan struct{})
	unclosedStream := make(chan audit.Event)
	ctrl := &fakeController{
		auditStream: unclosedStream,
		subscribeHook: func() {
			close(subscribed)
		},
	}
	sock := newTestSocketPath(t)
	srv := NewServer(sock, ctrl)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	for _, badQuery := range []string{
		"/v1/audit/tail?lines=abc",
		"/v1/audit/tail?lines=-5",
		"/v1/audit/tail?follow=bogus",
	} {
		if code, _ := rawUnixDo(t, sock, http.MethodGet, badQuery, nil); code != 400 {
			t.Fatalf("GET %s status=%d, want 400", badQuery, code)
		}
	}

	client := NewClient(sock)
	defer client.Close()
	streamDone := make(chan error, 1)
	go func() {
		cb := func(audit.Event) error { return nil }
		streamDone <- client.StreamAudit(context.Background(), 5, true, cb)
	}()

	select {
	case <-subscribed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SubscribeAudit")
	}

	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Shutdown stalled on follow stream (%v)", elapsed)
	}

	select {
	case err := <-streamDone:
		if err != nil {
			t.Fatalf("StreamAudit after Shutdown returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StreamAudit did not exit after Shutdown")
	}

	ctrl.mu.Lock()
	unsubs := ctrl.unsubCount
	ctrl.mu.Unlock()
	if unsubs != 1 {
		t.Fatalf("expected 1 unsub call, got %d", unsubs)
	}
}

func TestServer_SocketLifecycleAndHardening(t *testing.T) {
	t.Run("permissions_live_detection_and_double_shutdown_safe", func(t *testing.T) {
		baseDir := t.TempDir()
		sockDir := filepath.Join(baseDir, "runtime")
		sock := filepath.Join(sockDir, "admin.sock")

		ctrl := &fakeController{status: DaemonStatus{Version: "ok"}}
		srv1 := NewServer(sock, ctrl)
		if err := srv1.Start(); err != nil {
			t.Fatalf("srv1.Start() error = %v", err)
		}

		dirInfo, err := os.Stat(sockDir)
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("socket dir perm = %v err=%v, want 0700", dirInfo.Mode().Perm(), err)
		}
		sockInfo, err := os.Lstat(sock)
		if err != nil || sockInfo.Mode().Perm() != 0o600 {
			t.Fatalf("socket perm = %v err=%v, want 0600", sockInfo.Mode().Perm(), err)
		}

		// Live socket must reject a second daemon while leaving srv1 intact.
		srv2 := NewServer(sock, ctrl)
		if err := srv2.Start(); err == nil || !strings.Contains(err.Error(), "already listening") {
			t.Fatalf("expected 'already listening' error, got %v", err)
		}
		_ = srv2.Shutdown(context.Background())

		if err := srv1.Shutdown(context.Background()); err != nil {
			t.Fatalf("srv1.Shutdown: %v", err)
		}

		// Start srv3 on same path, then call srv1.Shutdown() again (no-op).
		srv3 := NewServer(sock, ctrl)
		if err := srv3.Start(); err != nil {
			t.Fatalf("srv3.Start: %v", err)
		}
		defer func() { _ = srv3.Shutdown(context.Background()) }()

		if err := srv1.Shutdown(context.Background()); err != nil {
			t.Fatalf("second srv1.Shutdown: %v", err)
		}
		if _, err := os.Lstat(sock); err != nil {
			t.Fatalf("srv3 socket unlinked by second srv1.Shutdown(): %v", err)
		}
		if err := os.Chmod(sockDir, 0o755); err == nil {
			if err := validateSocketDir(sockDir); err == nil {
				t.Fatal("expected validateSocketDir to reject 0755 permissions")
			}
			_ = os.Chmod(sockDir, 0o700)
		}
	})

	t.Run("refuses_non_socket_file_and_symlink", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		reg := filepath.Join(dir, "regular")
		if err := os.WriteFile(reg, []byte("keepme"), 0o600); err != nil {
			t.Fatal(err)
		}

		srv := NewServer(reg, &fakeController{})
		if err := srv.Start(); err == nil || !strings.Contains(err.Error(), "not a unix socket") {
			t.Fatalf("expected non-socket error for regular file, got %v", err)
		}
		if data, err := os.ReadFile(reg); err != nil || string(data) != "keepme" {
			t.Fatalf("regular file modified: data=%q err=%v", data, err)
		}

		link := filepath.Join(dir, "link")
		if err := os.Symlink(reg, link); err != nil {
			t.Fatal(err)
		}
		srvLink := NewServer(link, &fakeController{})
		err := srvLink.Start()
		if err == nil || !strings.Contains(err.Error(), "not a unix socket") {
			t.Fatalf("expected non-socket error for symlink, got %v", err)
		}
		if _, err := os.Lstat(link); err != nil {
			t.Fatalf("symlink removed unexpectedly: %v", err)
		}
	})

	t.Run("cleans_stale_unix_socket_and_checks_peercred", func(t *testing.T) {
		sock := newTestSocketPath(t)
		addr := &net.UnixAddr{Name: sock, Net: "unix"}
		ln, err := net.ListenUnix("unix", addr)
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()

		srv := NewServer(sock, &fakeController{status: DaemonStatus{Version: "recovered"}})
		if err := srv.Start(); err != nil {
			t.Fatalf("Start over stale socket failed: %v", err)
		}
		defer func() { _ = srv.Shutdown(context.Background()) }()

		c := NewClient(sock)
		defer c.Close()
		st, err := c.Status()
		if err != nil || st.Version != "recovered" {
			t.Fatalf("expected recovered status, got st=%+v err=%v", st, err)
		}

		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		if err := verifyPeerUID(p1, 1000); err == nil {
			t.Fatal("expected verifyPeerUID to reject non-unix net.Conn")
		}
	})

	t.Run("lifecycle_and_nil_guards", func(t *testing.T) {
		var nilSrv *Server
		if err := nilSrv.Start(); err == nil {
			t.Fatal("expected error on nil Server.Start")
		}
		if err := nilSrv.Shutdown(context.Background()); err != nil {
			t.Fatalf("expected nil on nil Server.Shutdown, got %v", err)
		}
		if err := NewServer("", &fakeController{}).Start(); err == nil {
			t.Fatal("expected error for empty socketPath")
		}
		if err := NewServer(newTestSocketPath(t), nil).Start(); err == nil {
			t.Fatal("expected error for nil Controller")
		}

		sock := newTestSocketPath(t)
		srv := NewServer(sock, &fakeController{})
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := srv.Start(); err == nil {
			t.Fatal("expected error on double Start")
		}
		if err := srv.Shutdown(nil); err != nil {
			t.Fatalf("Shutdown(nil): %v", err)
		}
		if err := srv.Start(); err == nil {
			t.Fatal("expected error on Start after Shutdown")
		}
	})
}

type fakeInspectorController struct {
	*fakeController
	tampered bool
	tools    []compiler.ToolManifest
}

func (f *fakeInspectorController) TOFUTampered() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tampered
}

func (f *fakeInspectorController) ListTools() []compiler.ToolManifest {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tools == nil {
		return nil
	}
	out := make([]compiler.ToolManifest, len(f.tools))
	copy(out, f.tools)
	return out
}

func TestServer_TOFUHeaderAndToolsEndpoint(t *testing.T) {
	// Plain Controller without optional inspector interfaces.
	plainCtrl := &fakeController{}
	_, plainClient, plainSock := startTestServer(t, plainCtrl)

	c := newRawUnixHTTPClient(plainSock)
	defer c.CloseIdleConnections()
	resp, err := c.Get("http://outpost.local/v1/tofu")
	if err != nil {
		t.Fatalf("GET /v1/tofu: %v", err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get("X-Outpost-TOFU-Tampered"); got != "" {
		t.Fatalf("expected no X-Outpost-TOFU-Tampered header for plain Controller, got %q", got)
	}
	pins, tampered, err := plainClient.ListTOFUWithStatus()
	if err != nil || tampered || len(pins) != 0 {
		t.Fatalf("ListTOFUWithStatus plain = (%+v, %v, %v)", pins, tampered, err)
	}
	tools, err := plainClient.ListTools()
	if err != nil || len(tools) != 0 {
		t.Fatalf("ListTools plain = (%+v, %v)", tools, err)
	}

	// Extended Controller implementing TOFUInspector + ToolInspector.
	extCtrl := &fakeInspectorController{
		fakeController: &fakeController{
			tofuPins: []TOFUPin{
				{Upstream: "fs", Tool: "read_file", Status: "trusted", CanonicalHash: "h1"},
			},
		},
		tampered: true,
		tools:    nil, // verify nil normalized to []
	}
	_, extClient, extSock := startTestServer(t, extCtrl)

	cExt := newRawUnixHTTPClient(extSock)
	defer cExt.CloseIdleConnections()
	respExt, err := cExt.Get("http://outpost.local/v1/tofu")
	if err != nil {
		t.Fatalf("GET /v1/tofu ext: %v", err)
	}
	_ = respExt.Body.Close()
	if got := respExt.Header.Get("X-Outpost-TOFU-Tampered"); got != "true" {
		t.Fatalf("X-Outpost-TOFU-Tampered = %q, want true", got)
	}

	pins, tampered, err = extClient.ListTOFUWithStatus()
	if err != nil || !tampered || len(pins) != 1 || pins[0].Tool != "read_file" {
		t.Fatalf("ListTOFUWithStatus ext = (%+v, %v, %v)", pins, tampered, err)
	}
	code, rawTools := rawUnixDo(t, extSock, http.MethodGet, "/v1/tools", nil)
	if code != http.StatusOK || strings.TrimSpace(string(rawTools)) != "[]" {
		t.Fatalf("GET /v1/tools nil slice: status=%d body=%q", code, rawTools)
	}

	extCtrl.mu.Lock()
	extCtrl.tampered = false
	extCtrl.tools = []compiler.ToolManifest{
		{Upstream: "fs", Tool: "read_file", Reasons: []string{"read-only"}},
	}
	extCtrl.mu.Unlock()

	_, tampered, err = extClient.ListTOFUWithStatus()
	if err != nil || tampered {
		t.Fatalf("ListTOFUWithStatus tampered=false got (%v, %v)", tampered, err)
	}
	tools, err = extClient.ListTools()
	if err != nil || len(tools) != 1 || tools[0].Tool != "read_file" {
		t.Fatalf("ListTools ext = (%+v, %v)", tools, err)
	}
}
