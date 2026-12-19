package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestClient_RPCsAndValidation(t *testing.T) {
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
		tofuPins: []TOFUPin{
			{Upstream: "fs", Tool: "read_file", Status: "trusted", CanonicalHash: "abc123"},
		},
		approvals: []PendingApprovalView{
			{ID: "apr_123", Upstream: "shell", Tool: "exec", RequiresOTP: true},
		},
		sessions: []SessionView{
			{SessionKey: "claude:sess-1", ClientID: "claude", SessionID: "sess-1", RiskScore: 42.5},
		},
	}

	_, client, _ := startTestServer(t, ctrl)

	st, err := client.Status()
	if err != nil || st.Version != "1.2.3" || len(st.Upstreams) != 1 {
		t.Fatalf("Status() unexpected: st=%+v err=%v", st, err)
	}
	ups, err := client.Upstreams()
	if err != nil || len(ups) != 1 || ups[0].ToolCount != 7 {
		t.Fatalf("Upstreams() unexpected: ups=%+v err=%v", ups, err)
	}

	for _, action := range []string{"start", "stop", "restart"} {
		if err := client.UpstreamAction("my/upstream:1", action); err != nil {
			t.Fatalf("UpstreamAction(%s) error = %v", action, err)
		}
	}
	if err := client.Reload(); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}

	pins, err := client.ListTOFU()
	if err != nil || len(pins) != 1 || pins[0].Tool != "read_file" {
		t.Fatalf("ListTOFU() unexpected: pins=%+v err=%v", pins, err)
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

	aprs, err := client.ListApprovals()
	if err != nil || len(aprs) != 1 || aprs[0].ID != "apr_123" {
		t.Fatalf("ListApprovals() unexpected: aprs=%+v err=%v", aprs, err)
	}
	if err := client.DecideApproval("apr/123", true, "654321", ""); err != nil {
		t.Fatalf("DecideApproval() error = %v", err)
	}
	sess, err := client.ListSessions()
	if err != nil || len(sess) != 1 || sess[0].SessionKey != "claude:sess-1" {
		t.Fatalf("ListSessions() unexpected: sess=%+v err=%v", sess, err)
	}
	if err := client.ResetSession("client-a:sess/1"); err != nil {
		t.Fatalf("ResetSession() error = %v", err)
	}

	// Pre-dial empty/whitespace argument validation.
	for _, errCase := range []error{
		client.UpstreamAction("", "start"),
		client.UpstreamAction("github", "   "),
		client.ApproveTOFU(""),
		client.RevokeTOFU(" "),
		client.DecideApproval("", true, "", ""),
		client.ResetSession(" "),
	} {
		if errCase == nil {
			t.Fatal("expected pre-dial validation error, got nil")
		}
	}

	// Server-side controller errors propagate cleanly through Client.
	ctrl.mu.Lock()
	ctrl.startErr = errors.New("boom start")
	ctrl.decideErr = errors.New("invalid otp")
	ctrl.mu.Unlock()
	if err := client.UpstreamAction("github", "start"); err == nil || err.Error() != "boom start" {
		t.Fatalf("expected 'boom start', got %v", err)
	}
	if err := client.DecideApproval("apr_1", true, "000000", ""); err == nil ||
		err.Error() != "invalid otp" {
		t.Fatalf("expected 'invalid otp', got %v", err)
	}

	// Nil Client guards & Close() idempotency.
	var nilClient *Client
	nilClient.Close()
	if _, err := nilClient.Status(); err == nil {
		t.Fatal("expected error on nil Client.Status")
	}
	if err := nilClient.StreamAudit(context.Background(), 1, false, func(audit.Event) error {
		return nil
	}); err == nil {
		t.Fatal("expected error on nil Client.StreamAudit")
	}
	if _, _, err := nilClient.ListTOFUWithStatus(); err == nil {
		t.Fatal("expected error on nil Client.ListTOFUWithStatus")
	}
	if _, err := nilClient.ListTools(); err == nil {
		t.Fatal("expected error on nil Client.ListTools")
	}
}

func TestTOFUPinEnrichedJSONCompatibility(t *testing.T) {
	// Basic pin omits optional fields when unset.
	basic := TOFUPin{
		Upstream:      "fs",
		Tool:          "read_file",
		Status:        "trusted",
		CanonicalHash: "abc",
	}
	rawBasic, err := json.Marshal(basic)
	if err != nil {
		t.Fatalf("Marshal basic: %v", err)
	}
	for _, forbidden := range []string{"pending_hash", "first_seen", "updated_at", "compiler_reasons", "declared_read_only", "declared_destructive"} {
		if strings.Contains(string(rawBasic), forbidden) {
			t.Fatalf("expected omitted field %q in %s", forbidden, rawBasic)
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	ro := true
	dest := false
	enriched := TOFUPin{
		Upstream:            "fs",
		Tool:                "read_file",
		Status:              "quarantined",
		CanonicalHash:       "abc",
		PendingHash:         "def",
		FirstSeen:           &now,
		UpdatedAt:           &now,
		CompilerReasons:     []string{"exec token"},
		DeclaredReadOnly:    &ro,
		DeclaredDestructive: &dest,
	}
	extCtrl := &fakeInspectorController{
		fakeController: &fakeController{tofuPins: []TOFUPin{enriched}},
		tampered:       true,
		tools: []compiler.ToolManifest{
			{Upstream: "fs", Tool: "read_file", Tier: core.Tier0Read, Reasons: []string{"exec token"}},
		},
	}
	_, client, _ := startTestServer(t, extCtrl)

	pins, tampered, err := client.ListTOFUWithStatus()
	if err != nil || !tampered || len(pins) != 1 {
		t.Fatalf("ListTOFUWithStatus = (%+v, %v, %v)", pins, tampered, err)
	}
	got := pins[0]
	if got.PendingHash != "def" || got.FirstSeen == nil || !got.FirstSeen.Equal(now) ||
		got.UpdatedAt == nil || !got.UpdatedAt.Equal(now) ||
		len(got.CompilerReasons) != 1 || got.CompilerReasons[0] != "exec token" ||
		got.DeclaredReadOnly == nil || !*got.DeclaredReadOnly ||
		got.DeclaredDestructive == nil || *got.DeclaredDestructive {
		t.Fatalf("enriched TOFUPin round-trip mismatch: %+v", got)
	}
	tools, err := client.ListTools()
	if err != nil || len(tools) != 1 || tools[0].Tier != core.Tier0Read {
		t.Fatalf("ListTools = (%+v, %v)", tools, err)
	}
}

func TestClient_ErrorFallbackAndNoRedirects(t *testing.T) {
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
}

func TestClient_StreamAudit(t *testing.T) {
	t.Run("history_and_lines_validation", func(t *testing.T) {
		now := time.Now().UTC()
		ctrl := &fakeController{
			auditHistory: []audit.Event{
				{Timestamp: now, TraceID: "t1", ClientID: "c1", Verdict: "ALLOW"},
				{Timestamp: now, TraceID: "t2", ClientID: "c1", Verdict: "DENY"},
			},
		}
		_, client, _ := startTestServer(t, ctrl)

		var got []audit.Event
		err := client.StreamAudit(context.Background(), 1, false, func(ev audit.Event) error {
			got = append(got, ev)
			return nil
		})
		if err != nil || len(got) != 1 || got[0].TraceID != "t2" {
			t.Fatalf("StreamAudit(lines=1) got=%+v err=%v", got, err)
		}

		got = nil
		err = client.StreamAudit(context.Background(), 0, false, func(ev audit.Event) error {
			got = append(got, ev)
			return nil
		})
		if err != nil || len(got) != 0 {
			t.Fatalf("StreamAudit(lines=0) got=%+v err=%v", got, err)
		}

		err = client.StreamAudit(context.Background(), -1, false, func(audit.Event) error {
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "invalid lines parameter") {
			t.Fatalf("expected invalid lines error, got %v", err)
		}
	})

	t.Run("follow_live_large_line_and_cancel", func(t *testing.T) {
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

		if ev1 := <-received; ev1.TraceID != "hist-1" {
			t.Fatalf("expected hist-1 first, got %+v", ev1)
		}

		ch <- audit.Event{
			Timestamp: time.Now().UTC(),
			TraceID:   "live-large",
			Verdict:   "ALLOW",
			Reason:    largeReason,
		}
		ev2 := <-received
		if ev2.TraceID != "live-large" || len(ev2.Reason) != len(largeReason) {
			t.Fatalf("large event corrupted: id=%q len=%d", ev2.TraceID, len(ev2.Reason))
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected nil on context cancel, got %v", err)
		}
	})

	t.Run("precanceled_ctx_and_callback_error", func(t *testing.T) {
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
		err := client.StreamAudit(preCtx, 5, false, func(audit.Event) error { return nil })
		if err != nil {
			t.Fatalf("expected nil on pre-cancelled context, got %v", err)
		}

		if err := client.StreamAudit(context.Background(), 5, false, nil); err == nil {
			t.Fatal("expected error for nil onEvent")
		}

		wantErr := errors.New("stop consumer")
		err = client.StreamAudit(context.Background(), 5, true, func(audit.Event) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected %v, got %v", wantErr, err)
		}
	})
}

func TestClient_ConcurrentAccess(t *testing.T) {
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

	for range workers {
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
			cb := func(audit.Event) error { return nil }
			if err := client.StreamAudit(context.Background(), 5, false, cb); err != nil {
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
