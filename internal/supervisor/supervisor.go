package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

type managedUpstream struct {
	name          string
	cfg           config.UpstreamConfig
	state         core.UpstreamState
	transport     transport.UpstreamTransport
	cancel        context.CancelFunc
	intentional   bool
	toolCount     int
	restartCount  int
	failureTimes  []time.Time
	lastError     string
	lastHealthyAt *time.Time
	lastUsedAt    time.Time
}

// Supervisor manages the process/transport lifecycle, crash recovery circuit
// breakers, idle reaping, and status snapshots for all configured MCP upstreams.
//
// Constructed by `internal/daemon` (`daemon.New`) via [New], queried on the
// request path by `internal/multiplexer`, and controlled by operators via
// `internal/control` (`outpost upstream`). Safe for concurrent use.
type Supervisor struct {
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.RWMutex
	upstreams map[string]*managedUpstream
	vault     *secrets.Vault
	factory   transport.TransportFactory
}

// New constructs a [Supervisor] initialized with all upstreams from cfg in
// [core.StateStopped], storing vault for resolving `secret://` credentials and
// factory for instantiating [transport.UpstreamTransport] implementations, and
// starts the background `15s` idle-reaper goroutine.
//
// Called by `internal/daemon.New` (and multiplexer/ingress/discovery tests).
// Callers should invoke [Supervisor.StopAll] on shutdown to stop the reaper
// and close active transports.
func New(cfg *config.Config, vault *secrets.Vault, factory transport.TransportFactory) *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Supervisor{
		ctx:       ctx,
		cancel:    cancel,
		upstreams: make(map[string]*managedUpstream, len(cfg.Upstreams)),
		vault:     vault,
		factory:   factory,
	}
	for name, uCfg := range cfg.Upstreams {
		s.upstreams[name] = &managedUpstream{
			name:  name,
			cfg:   uCfg,
			state: core.StateStopped,
		}
	}
	go s.reapIdleLoop()
	return s
}

// StartEager starts every upstream whose `Lifecycle.Mode` is `"eager"`.
//
// Called by `internal/daemon` (`Daemon.Run`) on startup; launch failures
// record `StateFailed` and `LastError` per upstream rather than aborting boot.
func (s *Supervisor) StartEager(ctx context.Context) {
	s.mu.RLock()
	var eager []string
	for name, u := range s.upstreams {
		if u.cfg.Lifecycle.Mode == "eager" {
			eager = append(eager, name)
		}
	}
	s.mu.RUnlock()

	for _, name := range eager {
		_ = s.StartUpstream(ctx, name)
	}
}

// StartUpstream launches the named upstream if stopped, degraded, or failed,
// resetting any prior circuit-breaker failure history when recovering from
// [core.StateFailed].
//
// Called by [Supervisor.StartEager], [Supervisor.GetTransport],
// [Supervisor.RestartUpstream], and `internal/daemon` (`StartUpstream` for
// `POST /v1/upstreams/{name}/start`).
func (s *Supervisor) StartUpstream(parentCtx context.Context, name string) error {
	s.mu.Lock()
	u, ok := s.upstreams[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("unknown upstream %q", name)
	}
	if u.state == core.StateHealthy || u.state == core.StateConnecting {
		s.mu.Unlock()
		return nil
	}
	// Reset circuit breaker history on explicit manual start
	if u.state == core.StateFailed {
		u.failureTimes = nil
	}
	u.state = core.StateConnecting
	u.intentional = false
	u.lastError = ""
	uCfg := u.cfg
	s.mu.Unlock()

	return s.launch(name, uCfg)
}

func (s *Supervisor) launch(name string, uCfg config.UpstreamConfig) error {
	resolvedEnv, err := s.vault.ResolveMap(uCfg.Env)
	if err != nil {
		s.setFailed(name, err)
		return err
	}
	resolvedHeaders, err := s.vault.ResolveMap(uCfg.Headers)
	if err != nil {
		s.setFailed(name, err)
		return err
	}

	if s.factory == nil {
		return fmt.Errorf("no transport factory configured")
	}

	tr, err := s.factory(name, resolvedEnv, resolvedHeaders)
	if err != nil {
		s.setFailed(name, err)
		return err
	}

	ctx, cancel := context.WithCancel(s.ctx)
	if err := tr.Start(ctx); err != nil {
		cancel()
		s.setFailed(name, err)
		return err
	}

	now := time.Now().UTC()
	s.mu.Lock()
	u, exists := s.upstreams[name]
	if !exists {
		s.mu.Unlock()
		cancel()
		_ = tr.Close()
		return fmt.Errorf("upstream %q removed during start", name)
	}
	u.transport = tr
	u.cancel = cancel
	u.state = core.StateHealthy
	u.lastHealthyAt = &now
	u.lastUsedAt = time.Now()
	s.mu.Unlock()

	go s.watchExit(name, tr)
	return nil
}

func (s *Supervisor) watchExit(name string, tr transport.UpstreamTransport) {
	exitErr, ok := <-tr.Done()
	if !ok && exitErr == nil {
		return
	}

	s.mu.Lock()
	u, exists := s.upstreams[name]
	if !exists || u.transport != tr || u.intentional {
		s.mu.Unlock()
		return
	}

	now := time.Now()
	maxRestarts := u.cfg.Lifecycle.MaxRestarts
	if maxRestarts <= 0 {
		maxRestarts = 5
	}
	window := 1 * time.Minute
	if d, err := time.ParseDuration(u.cfg.Lifecycle.RestartWindow); err == nil && d > 0 {
		window = d
	}

	// Prune failures outside window
	cutoff := now.Add(-window)
	kept := u.failureTimes[:0]
	for _, ts := range u.failureTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	u.failureTimes = kept

	errMsg := "process exited unexpectedly"
	if exitErr != nil {
		errMsg = exitErr.Error()
	}
	u.lastError = errMsg
	u.transport = nil
	if u.cancel != nil {
		u.cancel()
		u.cancel = nil
	}

	if len(u.failureTimes) >= maxRestarts {
		u.state = core.StateFailed
		u.lastError = fmt.Sprintf("circuit breaker tripped (%d failures in %s): %s", len(u.failureTimes), window, errMsg)
		s.mu.Unlock()
		return
	}

	u.state = core.StateDegraded
	u.restartCount++
	attempt := len(u.failureTimes)
	uCfg := u.cfg
	s.mu.Unlock()

	backoff := time.Duration(500*(1<<(attempt-1))) * time.Millisecond
	if backoff > 10*time.Second {
		backoff = 10 * time.Second
	}

	select {
	case <-s.ctx.Done():
		return
	case <-time.After(backoff):
		s.mu.RLock()
		u, stillExists := s.upstreams[name]
		shouldRetry := stillExists && u.state == core.StateDegraded && !u.intentional
		s.mu.RUnlock()
		if shouldRetry {
			_ = s.launch(name, uCfg)
		}
	}
}

// StopUpstream intentionally stops the named upstream, cancelling its runtime
// context, closing its transport, resetting `ToolCount` to 0, and moving it to
// [core.StateStopped] without triggering crash recovery.
//
// Called by [Supervisor.StopAll], [Supervisor.RestartUpstream], the idle reaper,
// and `internal/daemon` (`StopUpstream` for `POST /v1/upstreams/{name}/stop`).
func (s *Supervisor) StopUpstream(name string) error {
	s.mu.Lock()
	u, ok := s.upstreams[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("unknown upstream %q", name)
	}
	u.intentional = true
	cancel := u.cancel
	tr := u.transport
	u.cancel = nil
	u.transport = nil
	u.state = core.StateStopped
	u.toolCount = 0
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tr != nil {
		return tr.Close()
	}
	return nil
}

// RestartUpstream stops the named upstream, clears its circuit-breaker
// failure history, increments `RestartCount`, and starts it again.
//
// Called by `internal/daemon` (`RestartUpstream` for
// `POST /v1/upstreams/{name}/restart`).
func (s *Supervisor) RestartUpstream(ctx context.Context, name string) error {
	if err := s.StopUpstream(name); err != nil {
		return err
	}
	s.mu.Lock()
	if u, ok := s.upstreams[name]; ok {
		u.restartCount++
		u.failureTimes = nil
	}
	s.mu.Unlock()
	return s.StartUpstream(ctx, name)
}

// StopAll cancels the supervisor background context (stopping the idle reaper
// and retry timers) and stops every managed upstream transport.
//
// Called by `internal/daemon` (`Daemon.Run`) during graceful shutdown and in
// test cleanups.
func (s *Supervisor) StopAll() {
	s.cancel()
	s.mu.RLock()
	names := make([]string, 0, len(s.upstreams))
	for name := range s.upstreams {
		names = append(names, name)
	}
	s.mu.RUnlock()

	for _, name := range names {
		_ = s.StopUpstream(name)
	}
}

// Reload updates the active [secrets.Vault] and reconciles the managed
// upstream map against cfg: removed upstreams are stopped and deleted,
// existing upstreams receive updated configs for subsequent launches, and new
// upstreams are registered in [core.StateStopped].
//
// Called by `internal/daemon` (`Daemon.Reload`) on `SIGHUP` or `POST /v1/reload`.
func (s *Supervisor) Reload(cfg *config.Config, vault *secrets.Vault) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.vault = vault

	for name, u := range s.upstreams {
		if _, exists := cfg.Upstreams[name]; !exists {
			u.intentional = true
			if u.cancel != nil {
				u.cancel()
			}
			if u.transport != nil {
				_ = u.transport.Close()
			}
			delete(s.upstreams, name)
		}
	}

	for name, uCfg := range cfg.Upstreams {
		if existing, exists := s.upstreams[name]; exists {
			existing.cfg = uCfg
		} else {
			s.upstreams[name] = &managedUpstream{
				name:  name,
				cfg:   uCfg,
				state: core.StateStopped,
			}
		}
	}
}

// GetTransport returns an active [transport.UpstreamTransport] for name,
// updating its `lastUsedAt` timestamp for idle reaping and auto-starting
// `on_demand` upstreams when stopped.
//
// Called by `internal/multiplexer` on `tools/list` and `tools/call`. Fails if
// name is unknown or in [core.StateFailed].
func (s *Supervisor) GetTransport(ctx context.Context, name string) (transport.UpstreamTransport, error) {
	s.mu.Lock()
	u, ok := s.upstreams[name]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("unknown upstream %q", name)
	}
	if u.state == core.StateHealthy && u.transport != nil {
		u.lastUsedAt = time.Now()
		tr := u.transport
		s.mu.Unlock()
		return tr, nil
	}
	mode := u.cfg.Lifecycle.Mode
	state := u.state
	s.mu.Unlock()

	if state == core.StateFailed {
		return nil, fmt.Errorf("upstream %q is in FAILED state (run `outpost upstream restart %s`)", name, name)
	}

	// Auto-start on_demand (or stopped) upstreams on first request
	if mode == "" || mode == "on_demand" {
		if err := s.StartUpstream(ctx, name); err != nil {
			return nil, err
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		if u, ok := s.upstreams[name]; ok && u.transport != nil {
			return u.transport, nil
		}
	}

	return nil, fmt.Errorf("upstream %q unavailable (state=%s)", name, state)
}

// Snapshot returns a name-sorted slice of [control.UpstreamStatus] describing
// every configured upstream's transport, state, PID, tool count, restart
// count, and health/error metadata.
//
// Called by `internal/daemon` (`Daemon.Status` and `Daemon.Upstreams`) to
// serve `GET /v1/status` and `GET /v1/upstreams`.
func (s *Supervisor) Snapshot() []control.UpstreamStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	names := make([]string, 0, len(s.upstreams))
	for name := range s.upstreams {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]control.UpstreamStatus, 0, len(names))
	for _, name := range names {
		u := s.upstreams[name]
		pid := 0
		if u.transport != nil {
			pid = u.transport.PID()
		}
		out = append(out, control.UpstreamStatus{
			Name:          u.name,
			Transport:     u.cfg.Transport,
			State:         u.state,
			PID:           pid,
			ToolCount:     u.toolCount,
			RestartCount:  u.restartCount,
			LastError:     u.lastError,
			LastHealthyAt: u.lastHealthyAt,
		})
	}
	return out
}

func (s *Supervisor) setFailed(name string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.upstreams[name]; ok {
		u.state = core.StateFailed
		u.lastError = err.Error()
	}
}

// UpstreamNames returns a sorted slice of all currently configured upstream
// names.
//
// Called by `internal/multiplexer` when handling `tools/list`.
func (s *Supervisor) UpstreamNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	names := make([]string, 0, len(s.upstreams))
	for name := range s.upstreams {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// SetToolCount records the latest discovered tool count for name so it
// appears in [Supervisor.Snapshot].
//
// Called by `internal/multiplexer` after syncing `tools/list` from an upstream.
func (s *Supervisor) SetToolCount(name string, count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.upstreams[name]; ok {
		u.toolCount = count
	}
}

func (s *Supervisor) reapIdleLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.reapIdleOnce()
		}
	}
}

func (s *Supervisor) reapIdleOnce() {
	now := time.Now()
	var toStop []string

	s.mu.RLock()
	for name, u := range s.upstreams {
		if u.state != core.StateHealthy || u.transport == nil {
			continue
		}
		mode := u.cfg.Lifecycle.Mode
		if mode != "" && mode != "on_demand" {
			continue
		}
		if u.cfg.Lifecycle.IdleTimeout == "" {
			continue
		}
		d, err := time.ParseDuration(u.cfg.Lifecycle.IdleTimeout)
		if err != nil || d <= 0 {
			continue
		}
		if !u.lastUsedAt.IsZero() && now.Sub(u.lastUsedAt) >= d {
			toStop = append(toStop, name)
		}
	}
	s.mu.RUnlock()

	for _, name := range toStop {
		_ = s.StopUpstream(name)
	}
}

// BroadcastNotification forwards gateway-level JSON-RPC notifications (such
// as `notifications/cancelled` or `notifications/roots/list_changed`) to all
// currently [core.StateHealthy] upstreams.
//
// Called by `internal/multiplexer` (`HandleMessage`) on inbound client
// notifications.
func (s *Supervisor) BroadcastNotification(ctx context.Context, raw json.RawMessage) {
	s.mu.RLock()
	active := make([]transport.UpstreamTransport, 0, len(s.upstreams))
	for _, u := range s.upstreams {
		if u.state == core.StateHealthy && u.transport != nil {
			active = append(active, u.transport)
		}
	}
	s.mu.RUnlock()

	for _, tr := range active {
		_ = tr.Send(ctx, raw)
	}
}
