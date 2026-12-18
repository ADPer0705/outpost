package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

type mockTransport struct {
	recvCh    chan json.RawMessage
	doneCh    chan error
	closeOnce sync.Once
	closed    atomic.Bool

	startFn func(context.Context) error
	sentMu  sync.Mutex
	sent    []json.RawMessage
}

func newMockTransport() *mockTransport {
	return &mockTransport{
		recvCh: make(chan json.RawMessage, 8),
		doneCh: make(chan error, 1),
	}
}

func (m *mockTransport) Start(ctx context.Context) error {
	if m.startFn != nil {
		return m.startFn(ctx)
	}
	return nil
}

func (m *mockTransport) Send(_ context.Context, raw json.RawMessage) error {
	m.sentMu.Lock()
	m.sent = append(m.sent, raw)
	m.sentMu.Unlock()
	return nil
}

func (m *mockTransport) Receive() <-chan json.RawMessage { return m.recvCh }
func (m *mockTransport) Done() <-chan error              { return m.doneCh }
func (m *mockTransport) PID() int                        { return 4242 }
func (m *mockTransport) Close() error {
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		close(m.recvCh)
		close(m.doneCh)
	})
	return nil
}

func (m *mockTransport) crash(err error) {
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		m.doneCh <- err
		close(m.recvCh)
		close(m.doneCh)
	})
}

func openTestVault(t *testing.T, entries map[string]string) *secrets.Vault {
	t.Helper()
	dir := t.TempDir()
	kp := filepath.Join(dir, "master.key")
	vp := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(kp); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	v, err := secrets.OpenVault(kp, vp)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, val := range entries {
		if err := v.Set(k, val); err != nil {
			t.Fatalf("vault.Set(%q): %v", k, err)
		}
	}
	return v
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

	// 1. Auto-start on_demand upstream and verify idle reaper stops it.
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

	// 2. Crash-loop circuit breaker trips to FAILED after MaxRestarts=2.
	if err := sup.StartUpstream(context.Background(), "flaky-srv"); err != nil {
		t.Fatalf("StartUpstream flaky-srv: %v", err)
	}
	mu.Lock()
	first := created["flaky-srv"]
	mu.Unlock()
	first.crash(errors.New("boom 1"))

	// Wait for backoff (500ms) + relaunch, then crash second time.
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

func TestSupervisor_ConcurrentColdStartCoalescing(t *testing.T) {
	cfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"cold": {Transport: "stdio", Lifecycle: config.LifecycleConfig{Mode: "on_demand"}},
		},
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var launches atomic.Int32
	var startErr atomic.Pointer[error]

	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		launches.Add(1)
		mt := newMockTransport()
		mt.startFn = func(context.Context) error {
			close(entered)
			<-release
			if p := startErr.Load(); p != nil {
				return *p
			}
			return nil
		}
		return mt, nil
	}
	sup := New(cfg, nil, factory)
	defer sup.StopAll()

	const callers = 8
	var wg sync.WaitGroup
	trs := make([]transport.UpstreamTransport, callers)
	errs := make([]error, callers)

	// Start first caller so it enters launch().
	wg.Add(1)
	go func() {
		defer wg.Done()
		trs[0], errs[0] = sup.GetTransport(context.Background(), "cold")
	}()
	<-entered

	// Remaining callers arrive while StateConnecting; one has a short timeout.
	for i := 1; i < callers-1; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			trs[idx], errs[idx] = sup.GetTransport(context.Background(), "cold")
		}(i)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, timeoutErr := sup.GetTransport(shortCtx, "cold")
	if !errors.Is(timeoutErr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded for timed-out waiter, got %v", timeoutErr)
	}

	close(release)
	wg.Wait()

	if launches.Load() != 1 {
		t.Fatalf("expected 1 factory call across concurrent cold starts, got %d", launches.Load())
	}
	for i := 0; i < callers-1; i++ {
		if errs[i] != nil || trs[i] == nil || trs[i] != trs[0] {
			t.Fatalf("caller %d failed: tr=%v err=%v", i, trs[i], errs[i])
		}
	}

	// Verify failed launch propagates error to concurrent waiters.
	boom := errors.New("start failed")
	startErr.Store(&boom)
	entered2 := make(chan struct{})
	release2 := make(chan struct{})
	factory2 := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		mt := newMockTransport()
		mt.startFn = func(context.Context) error {
			close(entered2)
			<-release2
			return boom
		}
		return mt, nil
	}
	sup2 := New(cfg, nil, factory2)
	defer sup2.StopAll()

	errCh := make(chan error, 2)
	go func() { errCh <- sup2.StartUpstream(context.Background(), "cold") }()
	<-entered2
	go func() { errCh <- sup2.StartUpstream(context.Background(), "cold") }()
	time.Sleep(15 * time.Millisecond)
	close(release2)
	for i := 0; i < 2; i++ {
		if e := <-errCh; !errors.Is(e, boom) {
			t.Fatalf("waiter %d expected %v, got %v", i, boom, e)
		}
	}
}

func TestSupervisor_EagerConnectingCoalesceAndManualStop(t *testing.T) {
	cfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"eager-boot": {
				Transport: "stdio",
				Lifecycle: config.LifecycleConfig{Mode: "eager"},
			},
		},
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		mt := newMockTransport()
		mt.startFn = func(context.Context) error {
			close(entered)
			<-release
			return nil
		}
		return mt, nil
	}
	sup := New(cfg, nil, factory)
	defer sup.StopAll()

	go sup.StartEager(context.Background())
	<-entered

	// GetTransport while eager upstream is StateConnecting joins launch.
	trCh := make(chan transport.UpstreamTransport, 1)
	errCh := make(chan error, 1)
	go func() {
		tr, err := sup.GetTransport(context.Background(), "eager-boot")
		trCh <- tr
		errCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	close(release)

	if err := <-errCh; err != nil || <-trCh == nil {
		t.Fatalf("expected GetTransport on connecting eager upstream to succeed")
	}

	// Manually stopped eager upstream does NOT auto-start on GetTransport.
	if err := sup.StopUpstream("eager-boot"); err != nil {
		t.Fatalf("StopUpstream: %v", err)
	}
	if _, err := sup.GetTransport(context.Background(), "eager-boot"); err == nil {
		t.Fatal("expected error from GetTransport on stopped eager upstream")
	}
}

func TestSupervisor_StopDuringInFlightLaunch(t *testing.T) {
	cfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"race": {Transport: "stdio"},
		},
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var created *mockTransport

	factory := func(
		string, map[string]string, map[string]string,
	) (transport.UpstreamTransport, error) {
		mt := newMockTransport()
		mt.startFn = func(context.Context) error {
			close(entered)
			<-release
			return nil
		}
		created = mt
		return mt, nil
	}
	sup := New(cfg, nil, factory)
	defer sup.StopAll()

	errCh := make(chan error, 1)
	go func() {
		errCh <- sup.StartUpstream(context.Background(), "race")
	}()
	<-entered

	if err := sup.StopUpstream("race"); err != nil {
		t.Fatalf("StopUpstream: %v", err)
	}
	close(release)

	if err := <-errCh; err == nil {
		t.Fatal("expected error from launch interrupted by StopUpstream")
	}
	if !created.closed.Load() {
		t.Fatal("expected transport started during StopUpstream to be closed immediately")
	}
	for _, st := range sup.Snapshot() {
		if st.Name == "race" && st.State != core.StateStopped {
			t.Fatalf("expected state STOPPED, got %s", st.State)
		}
	}
}

func TestSupervisor_ReloadSecretsEagerRestartAndBroadcast(t *testing.T) {
	v1 := openTestVault(t, map[string]string{"tok": "secret-v1"})
	v2 := openTestVault(t, map[string]string{"tok": "secret-v2"})

	var (
		mu         sync.Mutex
		transports = make(map[string]*mockTransport)
		seenEnv    = make(map[string]map[string]string)
	)
	factory := func(name string, env, hdrs map[string]string) (transport.UpstreamTransport, error) {
		mt := newMockTransport()
		mu.Lock()
		transports[name] = mt
		seenEnv[name] = env
		mu.Unlock()
		return mt, nil
	}

	cfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"eager-u": {
				Transport: "stdio",
				Env:       map[string]string{"API_KEY": "secret://tok"},
				Lifecycle: config.LifecycleConfig{Mode: "eager"},
			},
			"lazy-u": {
				Transport: "stdio",
				Lifecycle: config.LifecycleConfig{Mode: "on_demand"},
			},
		},
	}

	sup := New(cfg, v1, factory)
	defer sup.StopAll()

	sup.StartEager(context.Background())
	mu.Lock()
	eagerTr := transports["eager-u"]
	eagerKey := seenEnv["eager-u"]["API_KEY"]
	_, lazyStarted := transports["lazy-u"]
	mu.Unlock()
	if eagerTr == nil || eagerKey != "secret-v1" || lazyStarted {
		t.Fatalf("unexpected StartEager state: tr=%v key=%q lazyStarted=%v",
			eagerTr, eagerKey, lazyStarted)
	}

	// SetToolCount, UpstreamNames, Snapshot LastHealthyAt copy safety.
	sup.SetToolCount("eager-u", 5)
	names := sup.UpstreamNames()
	if len(names) != 2 || names[0] != "eager-u" || names[1] != "lazy-u" {
		t.Fatalf("unexpected UpstreamNames: %v", names)
	}
	snaps := sup.Snapshot()
	if snaps[0].ToolCount != 5 || snaps[0].LastHealthyAt == nil {
		t.Fatalf("unexpected Snapshot: %+v", snaps[0])
	}
	// Mutate returned pointer; internal state must not change.
	*snaps[0].LastHealthyAt = time.Unix(1, 0)
	if sup.Snapshot()[0].LastHealthyAt.Equal(time.Unix(1, 0)) {
		t.Fatal("Snapshot aliased internal LastHealthyAt pointer")
	}

	// BroadcastNotification only sends to HEALTHY upstreams.
	notif := json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`)
	sup.BroadcastNotification(context.Background(), notif)
	eagerTr.sentMu.Lock()
	sentCount := len(eagerTr.sent)
	eagerTr.sentMu.Unlock()
	if sentCount != 1 {
		t.Fatalf("expected 1 broadcast sent to eager-u, got %d", sentCount)
	}

	// Reload: remove lazy-u, add new-u, swap vault to v2 -> eager-u restarts
	// cleanly with secret-v2. Also verify ToolCount resets on restart.
	newCfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"eager-u": cfg.Upstreams["eager-u"],
			"new-u":   {Transport: "stdio"},
		},
	}
	sup.Reload(newCfg, v2)
	deadline := time.Now().Add(time.Second)
	var restartedKey string
	for time.Now().Before(deadline) {
		mu.Lock()
		restartedKey = seenEnv["eager-u"]["API_KEY"]
		mu.Unlock()
		if restartedKey == "secret-v2" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if restartedKey != "secret-v2" {
		t.Fatalf("expected secret-v2 after Reload, got %q", restartedKey)
	}
	for _, st := range sup.Snapshot() {
		if st.Name == "eager-u" && st.ToolCount != 0 {
			t.Fatalf("expected ToolCount reset to 0 after Reload stop, got %d", st.ToolCount)
		}
	}

	// Verify removed upstream transport closed on Reload when active.
	if _, err := sup.GetTransport(context.Background(), "new-u"); err != nil {
		t.Fatalf("GetTransport new-u: %v", err)
	}
	mu.Lock()
	newTr := transports["new-u"]
	mu.Unlock()
	keepEagerCfg := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"eager-u": cfg.Upstreams["eager-u"],
		},
	}
	sup.Reload(keepEagerCfg, v2)
	if !newTr.closed.Load() {
		t.Fatal("expected removed upstream transport closed on Reload")
	}
}

func TestSupervisor_FailClosedNilVaultFactoryAndGuards(t *testing.T) {
	// Fail closed when secret:// has nil vault, or when factory is nil.
	cfgSecret := &config.Config{
		Upstreams: map[string]config.UpstreamConfig{
			"u1": {Transport: "stdio", Env: map[string]string{"K": "secret://missing_vault"}},
			"u2": {Transport: "stdio", Env: map[string]string{"K": "literal"}},
		},
	}
	supNoFactory := New(cfgSecret, nil, nil)
	defer supNoFactory.StopAll()

	errU1 := supNoFactory.StartUpstream(context.Background(), "u1")
	if errU1 == nil || !strings.Contains(errU1.Error(), "initialized vault") {
		t.Fatalf("expected nil-vault secret:// error, got %v", errU1)
	}
	errU2 := supNoFactory.StartUpstream(context.Background(), "u2")
	if errU2 == nil || !strings.Contains(errU2.Error(), "no transport factory") {
		t.Fatalf("expected nil-factory error, got %v", errU2)
	}
	for _, st := range supNoFactory.Snapshot() {
		if st.State != core.StateFailed {
			t.Fatalf("expected %s in StateFailed, got %s", st.Name, st.State)
		}
	}

	// Nil Supervisor and nil Config safety.
	var nilSup *Supervisor
	nilSup.StartEager(context.Background())
	nilSup.StopAll()
	nilSup.Reload(cfgSecret, nil)
	nilSup.SetToolCount("u1", 1)
	nilSup.BroadcastNotification(context.Background(), nil)
	if nilSup.Snapshot() != nil || nilSup.UpstreamNames() != nil {
		t.Fatal("expected nil slices from nil Supervisor")
	}
	if err := nilSup.StartUpstream(context.Background(), "u1"); err == nil {
		t.Fatal("expected error on nil StartUpstream")
	}
	if err := nilSup.StopUpstream("u1"); err == nil {
		t.Fatal("expected error on nil StopUpstream")
	}
	if err := nilSup.RestartUpstream(context.Background(), "u1"); err == nil {
		t.Fatal("expected error on nil RestartUpstream")
	}
	if _, err := nilSup.GetTransport(context.Background(), "u1"); err == nil {
		t.Fatal("expected error on nil GetTransport")
	}

	nilCfgSup := New(nil, nil, nil)
	defer nilCfgSup.StopAll()
	nilCfgSup.Reload(nil, nil)
}
