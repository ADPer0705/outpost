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

type Supervisor struct {
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.RWMutex
	upstreams map[string]*managedUpstream
	vault     *secrets.Vault
	factory   transport.TransportFactory
}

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

// BroadcastNotification forwards gateway-level JSON-RPC notifications to currently HEALTHY upstreams.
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
