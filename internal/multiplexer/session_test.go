package multiplexer

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/transport"
)

func TestUpstreamSessionServerReqBoundingAndMidFlightClose(t *testing.T) {
	srv := newFakeMCPServer()
	srv.recvCh = make(chan json.RawMessage, 64)

	started := make(chan struct{}, 32)
	release := make(chan struct{})
	var totalInvoked atomic.Int32

	sess := newUpstreamSession(
		"rogue",
		srv,
		nil,
		func(_ string, _ transport.UpstreamTransport, _ core.JSONRPCMessage) {
			totalInvoked.Add(1)
			started <- struct{}{}
			<-release
		},
	)

	loopDone := make(chan struct{})
	go func() {
		sess.readLoop()
		close(loopDone)
	}()

	// Flood more server-initiated requests than maxConcurrentServerReqs while
	// handlers remain blocked; excess requests drop without stalling readLoop.
	totalSent := maxConcurrentServerReqs + 10
	for i := 0; i < totalSent; i++ {
		frame, _ := json.Marshal(core.JSONRPCMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`1`),
			Method:  "sampling/createMessage",
		})
		srv.recvCh <- frame
	}

	for i := 0; i < maxConcurrentServerReqs; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for bounded handler %d", i)
		}
	}

	// Normal tools/call still succeeds while serverReqSem is saturated.
	if resp, err := sess.roundTrip(
		context.Background(), "tools/call", map[string]any{"x": 1},
	); err != nil || resp.Error != nil {
		t.Fatalf("expected roundTrip to succeed while handlers blocked: err=%v resp=%+v",
			err, resp)
	}
	close(release)
	_ = srv.Close()
	<-loopDone

	if !sess.isClosed() {
		t.Fatal("expected session isClosed() true after transport closed")
	}
	if got := int(totalInvoked.Load()); got > maxConcurrentServerReqs {
		t.Fatalf("serverReqSem failed to bound handlers: got %d > %d",
			got, maxConcurrentServerReqs)
	}

	// Transport closing mid-request unblocks pending roundTrip immediately.
	midSrv := &hangingTransport{recvCh: make(chan json.RawMessage), doneCh: make(chan error)}
	midSess := newUpstreamSession("mid-close", midSrv, nil, nil)
	midLoopDone := make(chan struct{})
	go func() {
		midSess.readLoop()
		close(midLoopDone)
	}()
	respErrCh := make(chan error, 1)
	go func() {
		_, err := midSess.roundTrip(context.Background(), "tools/call", map[string]any{"x": 1})
		respErrCh <- err
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		midSess.pendingMu.Lock()
		n := len(midSess.pending)
		midSess.pendingMu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(midSrv.recvCh)
	<-midLoopDone
	if err := <-respErrCh; err == nil || !strings.Contains(err.Error(), "closed connection") {
		t.Fatalf("expected mid-request closed connection error, got %v", err)
	}
}

func TestUpstreamSessionContextCancelAndSessionExpiredRetry(t *testing.T) {
	// Canceled context unblocks roundTrip cleanly and deletes pending entry.
	hangSrv := &hangingTransport{recvCh: make(chan json.RawMessage), doneCh: make(chan error)}
	sessHang := newUpstreamSession("hang", hangSrv, nil, nil)
	go sessHang.readLoop()
	defer close(hangSrv.recvCh)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := sessHang.roundTrip(
		ctx, "ping", map[string]any{},
	); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	sessHang.pendingMu.Lock()
	remaining := len(sessHang.pending)
	sessHang.pendingMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected canceled request evicted from pending map, got %d", remaining)
	}

	// ErrSessionExpired triggers resetInit + ensureInitialized + retry once.
	srv := newFakeMCPServer()
	sess := newUpstreamSession("retry", srv, nil, nil)
	go sess.readLoop()
	defer func() { _ = srv.Close() }()

	if err := sess.ensureInitialized(context.Background(), "1.0.0"); err != nil {
		t.Fatalf("ensureInitialized: %v", err)
	}
	epoch1 := sess.currentInitEpoch()
	srv.expireOnce.Store(true)

	resp, err := sess.roundTripWithRetry(
		context.Background(), "1.0.0", "tools/call", toolCallParams{Name: "echo"},
	)
	if err != nil || resp.Error != nil {
		t.Fatalf("roundTripWithRetry failed: err=%v resp=%+v", err, resp)
	}
	if sess.currentInitEpoch() != epoch1+1 {
		t.Fatalf("expected init epoch incremented on re-initialize, got %d want %d",
			sess.currentInitEpoch(), epoch1+1)
	}
}

type hangingTransport struct {
	mu     sync.Mutex
	recvCh chan json.RawMessage
	doneCh chan error
}

func (h *hangingTransport) Start(context.Context) error                 { return nil }
func (h *hangingTransport) Send(context.Context, json.RawMessage) error { return nil }
func (h *hangingTransport) Receive() <-chan json.RawMessage             { return h.recvCh }
func (h *hangingTransport) Done() <-chan error                          { return h.doneCh }
func (h *hangingTransport) PID() int                                    { return 10 }
func (h *hangingTransport) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return nil
}
