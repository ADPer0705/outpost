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
	"github.com/ADPer0705/outpost/internal/core"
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

func (f *fakeController) SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func()) {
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

func (f *fakeController) DecideApproval(id string, approve bool, otp, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decides = append(f.decides, fmt.Sprintf("%s:%t:%s:%s", id, approve, otp, reason))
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
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, NewClient(sock), sock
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

func rawUnixDo(t *testing.T, socketPath, method, path string, body []byte) (int, []byte) {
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
	resp, err := newRawUnixHTTPClient(socketPath).Do(req)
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

func TestServerClient_StatusAndUpstreams(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctrl := &fakeController{
		status: DaemonStatus{
			Version:    "1.2.3",
			PID:        4242,
			UptimeSec:  99,
			ListenAddr: "127.0.0.1:30000",
			SocketPath: "/tmp/test.sock",
			Upstreams: []UpstreamStatus{
				{
					Name:          "github",
					Transport:     "stdio",
					State:         core.StateHealthy,
					PID:           1111,
					ToolCount:     7,
					RestartCount:  1,
					LastHealthyAt: &now,
				},
			},
		},
		upstreams: []UpstreamStatus{
			{
				Name:      "github",
				Transport: "stdio",
				State:     core.StateHealthy,
				PID:       1111,
				ToolCount: 7,
			},
		},
	}

	_, client, sock := startTestServer(t, ctrl)

	st, err := client.Status()
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	if st.Version != "1.2.3" || st.PID != 4242 || len(st.Upstreams) != 1 || st.Upstreams[0].Name != "github" {
		t.Fatalf("unexpected status: %+v", st)
	}

	ups, err := client.Upstreams()
	if err != nil {
		t.Fatalf("Upstreams() error = %v", err)
	}
	if len(ups) != 1 || ups[0].ToolCount != 7 {
		t.Fatalf("unexpected upstreams: %+v", ups)
	}

	// Nil slices should serialize as [] rather than null.
	ctrl.mu.Lock()
	ctrl.status.Upstreams = nil
	ctrl.upstreams = nil
	ctrl.mu.Unlock()

	code, body := rawUnixDo(t, sock, http.MethodGet, "/v1/upstreams", nil)
	if code != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("GET /v1/upstreams nil slice: status=%d body=%q", code, string(body))
	}
	code, stBody := rawUnixDo(t, sock, http.MethodGet, "/v1/status", nil)
	if code != http.StatusOK || !strings.Contains(string(stBody), `"upstreams":[]`) {
		t.Fatalf("GET /v1/status nil upstreams: status=%d body=%q", code, string(stBody))
	}

	// Upstream actions including URL-escaped names.
	for _, action := range []string{"start", "stop", "restart"} {
		if err := client.UpstreamAction("my/upstream:1", action); err != nil {
			t.Fatalf("UpstreamAction(%s) error = %v", action, err)
		}
	}
	if err := client.UpstreamAction("github", "bogus"); err == nil || !strings.Contains(err.Error(), "unknown action: bogus") {
		t.Fatalf("expected unknown action error, got %v", err)
	}

	ctrl.mu.Lock()
	ctrl.startErr = errors.New("boom start")
	ctrl.mu.Unlock()
	if err := client.UpstreamAction("github", "start"); err == nil || err.Error() != "boom start" {
		t.Fatalf("expected controller error 'boom start', got %v", err)
	}

	if err := client.UpstreamAction("", "start"); err == nil {
		t.Fatal("expected error for empty upstream name")
	}
	if err := client.UpstreamAction("github", "   "); err == nil {
		t.Fatal("expected error for empty upstream action")
	}

	ctrl.mu.Lock()
	gotActions := append([]string(nil), ctrl.actions...)
	ctrl.mu.Unlock()
	if len(gotActions) < 3 || gotActions[0] != "start:my/upstream:1" || gotActions[1] != "stop:my/upstream:1" || gotActions[2] != "restart:my/upstream:1" {
		t.Fatalf("unexpected recorded actions: %+v", gotActions)
	}
}

func TestServerClient_Reload(t *testing.T) {
	ctrl := &fakeController{}
	_, client, _ := startTestServer(t, ctrl)

	if err := client.Reload(); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}

	ctrl.mu.Lock()
	ctrl.reloadErr = errors.New("invalid yaml")
	ctrl.mu.Unlock()

	if err := client.Reload(); err == nil || err.Error() != "invalid yaml" {
		t.Fatalf("expected 'invalid yaml', got %v", err)
	}
}

func TestServerClient_TOFU(t *testing.T) {
	ctrl := &fakeController{
		tofuPins: []TOFUPin{
			{
				Upstream:      "fs",
				Tool:          "read_file",
				Status:        "trusted",
				CanonicalHash: "abc123",
				Tier:          "TIER_0_READ",
			},
		},
	}
	_, client, sock := startTestServer(t, ctrl)

	pins, err := client.ListTOFU()
	if err != nil {
		t.Fatalf("ListTOFU() error = %v", err)
	}
	if len(pins) != 1 || pins[0].Tool != "read_file" {
		t.Fatalf("unexpected pins: %+v", pins)
	}

	ctrl.mu.Lock()
	ctrl.tofuPins = nil
	ctrl.mu.Unlock()
	code, body := rawUnixDo(t, sock, http.MethodGet, "/v1/tofu", nil)
	if code != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("GET /v1/tofu nil slice: status=%d body=%q", code, string(body))
	}

	if err := client.ApproveTOFU("fs__read_file"); err != nil {
		t.Fatalf("ApproveTOFU() error = %v", err)
	}
	if err := client.RevokeTOFU("fs__read_file"); err != nil {
		t.Fatalf("RevokeTOFU() error = %v", err)
	}
	if err := client.ResetTOFU("fs"); err != nil {
		t.Fatalf("ResetTOFU(fs) error = %v", err)
	}
	if err := client.ResetTOFU(""); err != nil {
		t.Fatalf("ResetTOFU('') error = %v", err)
	}

	// Empty body allowed on reset.
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/reset", nil); code != http.StatusOK {
		t.Fatalf("POST /v1/tofu/reset empty body: status=%d", code)
	}
	// Empty tool rejected on approve/revoke.
	if code, body := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", []byte(`{}`)); code != http.StatusBadRequest || !strings.Contains(string(body), "tool is required") {
		t.Fatalf("POST /v1/tofu/approve empty tool: status=%d body=%q", code, string(body))
	}
	if code, body := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/revoke", []byte(`{"tool":"  "}`)); code != http.StatusBadRequest || !strings.Contains(string(body), "tool is required") {
		t.Fatalf("POST /v1/tofu/revoke blank tool: status=%d body=%q", code, string(body))
	}
	// Unknown action rejected even without JSON body.
	if code, body := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/bogus", nil); code != http.StatusBadRequest || !strings.Contains(string(body), "unknown tofu action: bogus") {
		t.Fatalf("POST /v1/tofu/bogus: status=%d body=%q", code, string(body))
	}
	// Malformed JSON -> 400.
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", []byte(`{bad`)); code != http.StatusBadRequest {
		t.Fatalf("POST /v1/tofu/approve bad JSON: status=%d", code)
	}
	// Oversized body (>64 KiB) -> 413.
	huge := []byte(`{"tool":"` + strings.Repeat("a", maxControlBodyBytes+100) + `"}`)
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/tofu/approve", huge); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /v1/tofu/approve oversized: status=%d want 413", code)
	}
}

func TestServerClient_ApprovalsAndSessions(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ctrl := &fakeController{
		approvals: []PendingApprovalView{
			{
				ID:          "apr_123",
				TraceID:     "tr_1",
				ClientID:    "claude",
				SessionID:   "sess-1",
				Upstream:    "shell",
				Tool:        "exec",
				Tier:        "TIER_3_DESTRUCTIVE",
				Reason:      "destructive command",
				RequiresOTP: true,
				CreatedAt:   now,
				ExpiresAt:   now.Add(2 * time.Minute),
			},
		},
		sessions: []SessionView{
			{
				SessionKey: "claude:sess-1",
				ClientID:   "claude",
				SessionID:  "sess-1",
				RiskScore:  42.5,
				State:      "elevated",
			},
		},
	}
	_, client, sock := startTestServer(t, ctrl)

	approvals, err := client.ListApprovals()
	if err != nil {
		t.Fatalf("ListApprovals() error = %v", err)
	}
	if len(approvals) != 1 || approvals[0].ID != "apr_123" {
		t.Fatalf("unexpected approvals: %+v", approvals)
	}

	sessions, err := client.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(sessions) != 1 || sessions[0].SessionKey != "claude:sess-1" {
		t.Fatalf("unexpected sessions: %+v", sessions)
	}

	ctrl.mu.Lock()
	ctrl.approvals = nil
	ctrl.sessions = nil
	ctrl.mu.Unlock()
	if code, body := rawUnixDo(t, sock, http.MethodGet, "/v1/approvals", nil); code != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("GET /v1/approvals nil slice: status=%d body=%q", code, string(body))
	}
	if code, body := rawUnixDo(t, sock, http.MethodGet, "/v1/sessions", nil); code != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("GET /v1/sessions nil slice: status=%d body=%q", code, string(body))
	}

	if err := client.DecideApproval("apr/123", true, "654321", ""); err != nil {
		t.Fatalf("DecideApproval(approve) error = %v", err)
	}
	if err := client.DecideApproval("apr_123", false, "", "too risky"); err != nil {
		t.Fatalf("DecideApproval(deny) error = %v", err)
	}
	if err := client.DecideApproval("", true, "", ""); err == nil {
		t.Fatal("expected error for empty approval id")
	}

	ctrl.mu.Lock()
	ctrl.decideErr = errors.New("invalid otp")
	ctrl.mu.Unlock()
	if err := client.DecideApproval("apr_123", true, "000000", ""); err == nil || err.Error() != "invalid otp" {
		t.Fatalf("expected 'invalid otp', got %v", err)
	}

	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/approvals/apr_123/decide", []byte(`{bad`)); code != http.StatusBadRequest {
		t.Fatalf("bad JSON decide: status=%d", code)
	}
	huge := []byte(`{"reason":"` + strings.Repeat("r", maxControlBodyBytes+100) + `"}`)
	if code, _ := rawUnixDo(t, sock, http.MethodPost, "/v1/approvals/apr_123/decide", huge); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized decide: status=%d want 413", code)
	}

	if err := client.ResetSession("client-a:sess/1"); err != nil {
		t.Fatalf("ResetSession() error = %v", err)
	}
	if err := client.ResetSession(" "); err == nil {
		t.Fatal("expected error for blank session id")
	}

	ctrl.mu.Lock()
	ctrl.resetSessErr = errors.New(`session "missing" not found`)
	ctrl.mu.Unlock()
	if err := client.ResetSession("missing"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}

	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	if len(ctrl.decides) < 2 || ctrl.decides[0] != "apr/123:true:654321:" || ctrl.decides[1] != "apr_123:false::too risky" {
		t.Fatalf("unexpected decides: %+v", ctrl.decides)
	}
	if len(ctrl.resets) < 1 || ctrl.resets[0] != "client-a:sess/1" {
		t.Fatalf("unexpected resets: %+v", ctrl.resets)
	}
}

func TestServerClient_StreamAudit(t *testing.T) {
	t.Run("history_and_lines_validation", func(t *testing.T) {
		now := time.Now().UTC()
		ctrl := &fakeController{
			auditHistory: []audit.Event{
				{Timestamp: now, TraceID: "t1", ClientID: "c1", Method: "tools/call", Upstream: "u1", Tool: "a", Verdict: "ALLOW"},
				{Timestamp: now, TraceID: "t2", ClientID: "c1", Method: "tools/call", Upstream: "u1", Tool: "b", Verdict: "DENY"},
			},
		}
		_, client, sock := startTestServer(t, ctrl)

		var got []audit.Event
		if err := client.StreamAudit(context.Background(), 1, false, func(ev audit.Event) error {
			got = append(got, ev)
			return nil
		}); err != nil {
			t.Fatalf("StreamAudit(lines=1) error = %v", err)
		}
		if len(got) != 1 || got[0].TraceID != "t2" {
			t.Fatalf("expected only t2, got %+v", got)
		}

		got = nil
		if err := client.StreamAudit(context.Background(), 0, false, func(ev audit.Event) error {
			got = append(got, ev)
			return nil
		}); err != nil {
			t.Fatalf("StreamAudit(lines=0) error = %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected 0 events for lines=0, got %+v", got)
		}

		// Negative lines via Client and non-numeric lines via raw HTTP should return 400.
		if err := client.StreamAudit(context.Background(), -1, false, func(audit.Event) error { return nil }); err == nil || !strings.Contains(err.Error(), "invalid lines parameter") {
			t.Fatalf("expected invalid lines error, got %v", err)
		}
		if code, _ := rawUnixDo(t, sock, http.MethodGet, "/v1/audit/tail?lines=abc", nil); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for lines=abc, got %d", code)
		}
	})

	t.Run("follow_live_and_large_line_and_cancel", func(t *testing.T) {
		ch := make(chan audit.Event, 4)
		ctrl := &fakeController{
			auditHistory: []audit.Event{
				{Timestamp: time.Now().UTC(), TraceID: "hist-1", Verdict: "ALLOW"},
			},
			auditStream: ch,
		}
		_, client, _ := startTestServer(t, ctrl)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		largeReason := strings.Repeat("x", 256*1024)
		received := make(chan audit.Event, 4)
		errCh := make(chan error, 1)
		go func() {
			errCh <- client.StreamAudit(ctx, 10, true, func(ev audit.Event) error {
				received <- ev
				return nil
			})
		}()

		ev1 := <-received
		if ev1.TraceID != "hist-1" {
			t.Fatalf("expected hist-1 first, got %+v", ev1)
		}

		ch <- audit.Event{Timestamp: time.Now().UTC(), TraceID: "live-large", Verdict: "ALLOW", Reason: largeReason}
		ev2 := <-received
		if ev2.TraceID != "live-large" || len(ev2.Reason) != len(largeReason) {
			t.Fatalf("large audit event corrupted: id=%q reasonLen=%d", ev2.TraceID, len(ev2.Reason))
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected nil on context cancel, got %v", err)
		}
	})

	t.Run("precanceled_ctx_and_callback_error_and_nil_guards", func(t *testing.T) {
		ctrl := &fakeController{
			auditHistory: []audit.Event{
				{Timestamp: time.Now().UTC(), TraceID: "hist-1", Verdict: "ALLOW"},
			},
			nilAuditStream: true,
			nilAuditUnsub:  true,
		}
		_, client, _ := startTestServer(t, ctrl)

		preCtx, preCancel := context.WithCancel(context.Background())
		preCancel()
		if err := client.StreamAudit(preCtx, 5, false, func(audit.Event) error { return nil }); err != nil {
			t.Fatalf("expected nil on pre-cancelled context, got %v", err)
		}

		if err := client.StreamAudit(context.Background(), 5, false, nil); err == nil {
			t.Fatal("expected error for nil onEvent")
		}

		wantErr := errors.New("stop consumer")
		if err := client.StreamAudit(context.Background(), 5, true, func(audit.Event) error {
			return wantErr
		}); !errors.Is(err, wantErr) {
			t.Fatalf("expected %v, got %v", wantErr, err)
		}
	})

	t.Run("shutdown_unblocks_active_follow_stream", func(t *testing.T) {
		subscribed := make(chan struct{})
		unclosedStream := make(chan audit.Event) // intentionally never closed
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
		client := NewClient(sock)

		streamDone := make(chan error, 1)
		go func() {
			streamDone <- client.StreamAudit(context.Background(), 5, true, func(audit.Event) error { return nil })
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
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("Shutdown took too long (%v); follow stream likely blocked it", elapsed)
		}

		select {
		case err := <-streamDone:
			if err != nil {
				t.Fatalf("StreamAudit after Shutdown returned %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("StreamAudit did not exit after Server.Shutdown")
		}

		ctrl.mu.Lock()
		unsubs := ctrl.unsubCount
		ctrl.mu.Unlock()
		if unsubs != 1 {
			t.Fatalf("expected 1 unsub call, got %d", unsubs)
		}
	})
}

func TestServer_SocketLifecycleAndHardening(t *testing.T) {
	t.Run("permissions_live_detection_and_shutdown_does_not_unlink_live_socket", func(t *testing.T) {
		baseDir := t.TempDir()
		sockDir := filepath.Join(baseDir, "runtime")
		sock := filepath.Join(sockDir, "admin.sock")

		ctrl := &fakeController{status: DaemonStatus{Version: "ok"}}
		srv1 := NewServer(sock, ctrl)
		if err := srv1.Start(); err != nil {
			t.Fatalf("srv1.Start() error = %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv1.Shutdown(ctx)
		}()

		dirInfo, err := os.Stat(sockDir)
		if err != nil {
			t.Fatalf("Stat(sockDir): %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("socket dir perm = %o, want 0700", perm)
		}
		sockInfo, err := os.Lstat(sock)
		if err != nil {
			t.Fatalf("Lstat(sock): %v", err)
		}
		if perm := sockInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("socket perm = %o, want 0600", perm)
		}

		// Second server on same path must fail and its Shutdown must NOT delete srv1's socket.
		srv2 := NewServer(sock, ctrl)
		if err := srv2.Start(); err == nil || !strings.Contains(err.Error(), "already listening") {
			t.Fatalf("expected 'already listening' error, got %v", err)
		}
		if err := srv2.Shutdown(context.Background()); err != nil {
			t.Fatalf("srv2.Shutdown() error = %v", err)
		}

		if _, err := os.Lstat(sock); err != nil {
			t.Fatalf("srv1 socket missing after srv2.Shutdown(): %v", err)
		}
		if st, err := NewClient(sock).Status(); err != nil || st.Version != "ok" {
			t.Fatalf("srv1 unreachable after srv2.Shutdown(): st=%+v err=%v", st, err)
		}
	})

	t.Run("refuses_non_socket_file_and_symlink", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("Chmod temp dir: %v", err)
		}
		reg := filepath.Join(dir, "regular")
		if err := os.WriteFile(reg, []byte("keepme"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		srv := NewServer(reg, &fakeController{})
		if err := srv.Start(); err == nil || !strings.Contains(err.Error(), "not a unix socket") {
			t.Fatalf("expected non-socket error for regular file, got %v", err)
		}
		data, err := os.ReadFile(reg)
		if err != nil || string(data) != "keepme" {
			t.Fatalf("regular file modified/removed: data=%q err=%v", string(data), err)
		}

		link := filepath.Join(dir, "link")
		if err := os.Symlink(reg, link); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		srvLink := NewServer(link, &fakeController{})
		if err := srvLink.Start(); err == nil || !strings.Contains(err.Error(), "not a unix socket") {
			t.Fatalf("expected non-socket error for symlink, got %v", err)
		}
		if _, err := os.Lstat(link); err != nil {
			t.Fatalf("symlink should remain intact: %v", err)
		}
	})

	t.Run("cleans_stale_unix_socket", func(t *testing.T) {
		sock := newTestSocketPath(t)
		addr := &net.UnixAddr{Name: sock, Net: "unix"}
		ln, err := net.ListenUnix("unix", addr)
		if err != nil {
			t.Fatalf("ListenUnix: %v", err)
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()

		srv := NewServer(sock, &fakeController{status: DaemonStatus{Version: "recovered"}})
		if err := srv.Start(); err != nil {
			t.Fatalf("Start over stale socket failed: %v", err)
		}
		defer func() { _ = srv.Shutdown(context.Background()) }()

		st, err := NewClient(sock).Status()
		if err != nil || st.Version != "recovered" {
			t.Fatalf("expected recovered status, got st=%+v err=%v", st, err)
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

		var nilClient *Client
		if _, err := nilClient.Status(); err == nil {
			t.Fatal("expected error on nil Client.Status")
		}
		if err := nilClient.StreamAudit(context.Background(), 1, false, func(audit.Event) error { return nil }); err == nil {
			t.Fatal("expected error on nil Client.StreamAudit")
		}
	})

	t.Run("empty_error_field_and_redirect_handling", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/empty-err" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": ""})
				return
			}
			http.Redirect(w, r, "/v1/status", http.StatusMovedPermanently)
		}))
		defer ts.Close()

		c := &Client{
			socketPath: "test",
			httpClient: &http.Client{CheckRedirect: noRedirects},
		}
		resp, err := c.httpClient.Get(ts.URL + "/empty-err")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		defer resp.Body.Close()
		err = readControlError(resp)
		if err == nil || err.Error() != "control plane returned HTTP 400" {
			t.Fatalf("expected HTTP 400 fallback for empty error field, got %v", err)
		}

		respRedir, err := c.httpClient.Post(ts.URL+"/redir", "application/json", nil)
		if err != nil {
			t.Fatalf("Post redirect: %v", err)
		}
		defer respRedir.Body.Close()
		if respRedir.StatusCode != http.StatusMovedPermanently {
			t.Fatalf("expected 301 without following redirect, got %d", respRedir.StatusCode)
		}
	})
}

func TestServerClient_ConcurrentAccess(t *testing.T) {
	ch := make(chan audit.Event, 32)
	ctrl := &fakeController{
		status: DaemonStatus{Version: "1.0.0", PID: 1},
		upstreams: []UpstreamStatus{
			{Name: "u1", Transport: "stdio", State: core.StateHealthy},
		},
		tofuPins:     []TOFUPin{{Upstream: "u1", Tool: "t1", Status: "trusted"}},
		approvals:    []PendingApprovalView{{ID: "apr_1", Upstream: "u1", Tool: "t1"}},
		sessions:     []SessionView{{SessionKey: "c:s", ClientID: "c", SessionID: "s"}},
		auditHistory: []audit.Event{{Timestamp: time.Now().UTC(), TraceID: "h1", Verdict: "ALLOW"}},
		auditStream:  ch,
	}
	_, client, _ := startTestServer(t, ctrl)

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Status(); err != nil {
				errCh <- err
			}
			if _, err := client.Upstreams(); err != nil {
				errCh <- err
			}
			if err := client.Reload(); err != nil {
				errCh <- err
			}
			if _, err := client.ListTOFU(); err != nil {
				errCh <- err
			}
			if _, err := client.ListApprovals(); err != nil {
				errCh <- err
			}
			if _, err := client.ListSessions(); err != nil {
				errCh <- err
			}
			if err := client.StreamAudit(context.Background(), 5, false, func(audit.Event) error { return nil }); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent RPC error: %v", err)
	}
}
