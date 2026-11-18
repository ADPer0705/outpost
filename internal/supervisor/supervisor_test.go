package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/transport"
)

type mockTransport struct {
	recvCh    chan json.RawMessage
	doneCh    chan error
	closeOnce sync.Once
}

func newMockTransport() *mockTransport {
	return &mockTransport{
		recvCh: make(chan json.RawMessage, 8),
		doneCh: make(chan error, 1),
	}
}

func (m *mockTransport) Start(context.Context) error                 { return nil }
func (m *mockTransport) Send(context.Context, json.RawMessage) error { return nil }
func (m *mockTransport) Receive() <-chan json.RawMessage             { return m.recvCh }
func (m *mockTransport) Done() <-chan error                          { return m.doneCh }
func (m *mockTransport) PID() int                                    { return 4242 }
func (m *mockTransport) Close() error {
	m.closeOnce.Do(func() {
		close(m.recvCh)
		close(m.doneCh)
	})
	return nil
}

func (m *mockTransport) crash(err error) {
	m.closeOnce.Do(func() {
		m.doneCh <- err
		close(m.recvCh)
		close(m.doneCh)
	})
}

func TestSupervisorIdleReaperAndCircuitBreaker(t *testing.T) {
	cfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"idle-srv": {
				Transport: "stdio",
				Lifecycle: config.LifecycleConfig{
					Mode:        "on_demand",
					IdleTimeout: "50ms",
				},
			},
			"flaky-srv": {
				Transport: "stdio",
				Lifecycle: config.LifecycleConfig{
					Mode:          "on_demand",
					MaxRestarts:   2,
					RestartWindow: "1m",
				},
			},
		},
	}

	var (
		mu      sync.Mutex
		created = make(map[string]*mockTransport)
	)
	factory := func(name string, _, _ map[string]string) (transport.UpstreamTransport, error) {
		mt := newMockTransport()
		mu.Lock()
		created[name] = mt
		mu.Unlock()
		return mt, nil
	}

	sup := New(cfg, nil, factory)
	defer sup.StopAll()

	// 1. Auto-start on_demand upstream and verify idle reaper stops it
	if _, err := sup.GetTransport(context.Background(), "idle-srv"); err != nil {
		t.Fatalf("GetTransport idle-srv: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	sup.reapIdleOnce()

	for _, st := range sup.Snapshot() {
		if st.Name == "idle-srv" && st.State != core.StateStopped {
			t.Fatalf("expected idle-srv to be reaped to STOPPED, got %s", st.State)
		}
	}

	// 2. Crash-loop circuit breaker trips to FAILED after MaxRestarts=2
	if err := sup.StartUpstream(context.Background(), "flaky-srv"); err != nil {
		t.Fatalf("StartUpstream flaky-srv: %v", err)
	}
	mu.Lock()
	first := created["flaky-srv"]
	mu.Unlock()
	first.crash(errors.New("boom 1"))

	// Wait for backoff (500ms) + relaunch, then crash second time
	time.Sleep(650 * time.Millisecond)
	mu.Lock()
	second := created["flaky-srv"]
	mu.Unlock()
	second.crash(errors.New("boom 2"))

	time.Sleep(50 * time.Millisecond)
	for _, st := range sup.Snapshot() {
		if st.Name == "flaky-srv" && st.State != core.StateFailed {
			t.Fatalf("expected flaky-srv circuit breaker to trip to FAILED, got %s", st.State)
		}
	}
}
