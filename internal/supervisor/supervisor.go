package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

// =============================================================================
// Types
// =============================================================================

// managedUpstream tracks runtime transport handles, circuit-breaker failure
// history, and lifecycle metadata for a single configured upstream.
type managedUpstream struct {
	name          string
	cfg           config.UpstreamConfig
	state         core.UpstreamState
	transport     transport.UpstreamTransport
	cancel        context.CancelFunc
	launchCancel  context.CancelFunc
	startingCh    chan struct{}
	launchErr     error
	launchDigest  string
	intentional   bool
	toolCount     int
	restartCount  int
	failureTimes  []time.Time
	lastError     string
	lastHealthyAt *time.Time
	lastUsedAt    time.Time
}

// closingResource pairs deferred context cancels and an active transport to
// close outside `s.mu`.
type closingResource struct {
	launchCancel context.CancelFunc
	cancel       context.CancelFunc
	tr           transport.UpstreamTransport
}

// close cancels both contexts and closes tr if present, returning any transport
// close error.
func (r closingResource) close() error {
	if r.launchCancel != nil {
		r.launchCancel()
	}
	if r.cancel != nil {
		r.cancel()
	}
	if r.tr != nil {
		return r.tr.Close()
	}
	return nil
}

// detachStoppedLocked transitions u into [core.StateStopped] under `s.mu` and
// clears active runtime handles, returning them for deferred cleanup.
func (u *managedUpstream) detachStoppedLocked() closingResource {
	res := closingResource{
		launchCancel: u.launchCancel,
		cancel:       u.cancel,
		tr:           u.transport,
	}
	u.intentional = true
	u.cancel = nil
	u.launchCancel = nil
	u.startingCh = nil
	u.transport = nil
	u.launchDigest = ""
	u.state = core.StateStopped
	u.toolCount = 0
	return res
}

// Supervisor manages the process/transport lifecycle, crash recovery circuit
// breakers, idle reaping, and status snapshots for all configured MCP
// upstreams.
//
// Constructed by `internal/daemon` (`daemon.New`) via [New], queried on the
// request path by `internal/multiplexer`, and controlled by operators via
// `internal/control` (`outpost upstream`). Safe for concurrent use and nil-safe
// on exported methods.
type Supervisor struct {
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.RWMutex
	upstreams map[string]*managedUpstream
	vault     *secrets.Vault
	factory   transport.TransportFactory
}

// =============================================================================
// Construction
// =============================================================================

// New constructs a [Supervisor] initialized with all upstreams from cfg in
// [core.StateStopped], storing vault for resolving `secret://` credentials and
// factory for instantiating [transport.UpstreamTransport] implementations, and
// starts the background `15s` idle-reaper goroutine.
//
// Called by `internal/daemon.New` (and multiplexer/ingress/discovery tests).
// Callers should invoke [Supervisor.StopAll] on shutdown to stop the reaper
// and close active transports.
func New(
	cfg *config.Config,
	vault *secrets.Vault,
	factory transport.TransportFactory,
) *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	var upCfg map[string]config.UpstreamConfig
	if cfg != nil {
		upCfg = cfg.Upstreams
	}
	s := &Supervisor{
		ctx:       ctx,
		cancel:    cancel,
		upstreams: make(map[string]*managedUpstream, len(upCfg)),
		vault:     vault,
		factory:   factory,
	}
	for name, uCfg := range upCfg {
		s.upstreams[name] = &managedUpstream{
			name:  name,
			cfg:   uCfg,
			state: core.StateStopped,
		}
	}
	go s.reapIdleLoop()
	return s
}

// =============================================================================
// Lifecycle & crash recovery
// =============================================================================

// StartEager starts every upstream whose `Lifecycle.Mode` is `"eager"`.
//
// Called by `internal/daemon` (`Daemon.Run`) on startup; launch failures
// record `StateFailed` and `LastError` per upstream rather than aborting boot.
func (s *Supervisor) StartEager(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.RLock()
	var eager []string
	for name, u := range s.upstreams {
		if u.cfg.Lifecycle.Mode == "eager" {
			eager = append(eager, name)
		}
	}
	s.mu.RUnlock()

	sort.Strings(eager)
	for _, name := range eager {
		_ = s.StartUpstream(ctx, name)
	}
}

// StartUpstream launches the named upstream if stopped, degraded, or failed,
// resetting any prior circuit-breaker failure history when recovering from
// [core.StateFailed]. Concurrent callers racing on an in-flight start wait for
// the active launch (respecting parentCtx) rather than returning prematurely.
//
// Called by [Supervisor.StartEager], [Supervisor.GetTransport],
// [Supervisor.RestartUpstream], and `internal/daemon` (`StartUpstream` for
// `POST /v1/upstreams/{name}/start`).
func (s *Supervisor) StartUpstream(parentCtx context.Context, name string) error {
	if s == nil {
		return errors.New("supervisor is nil")
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	s.mu.Lock()
	if s.ctx != nil && s.ctx.Err() != nil {
		s.mu.Unlock()
		return s.ctx.Err()
	}
	u, ok := s.upstreams[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("unknown upstream %q", name)
	}
	if u.state == core.StateHealthy && u.transport != nil {
		s.mu.Unlock()
		return nil
	}
	if u.state == core.StateConnecting && u.startingCh != nil {
		waitCh := u.startingCh
		s.mu.Unlock()

		var sDone <-chan struct{}
		if s.ctx != nil {
			sDone = s.ctx.Done()
		}
		select {
		case <-waitCh:
		case <-parentCtx.Done():
			return parentCtx.Err()
		case <-sDone:
			return s.ctx.Err()
		}

		s.mu.RLock()
		defer s.mu.RUnlock()
		u, exists := s.upstreams[name]
		if !exists {
			return fmt.Errorf("unknown upstream %q", name)
		}
		if u.state == core.StateHealthy && u.transport != nil {
			return nil
		}
		if u.launchErr != nil {
			return u.launchErr
		}
		return fmt.Errorf("upstream %q unavailable (state=%s)", name, u.state)
	}

	// Reset circuit breaker history on explicit manual start.
	if u.state == core.StateFailed {
		u.failureTimes = nil
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	launchCtx, launchCancel := context.WithCancel(baseCtx)
	ch := make(chan struct{})
	u.state = core.StateConnecting
	u.intentional = false
	u.lastError = ""
	u.launchErr = nil
	u.startingCh = ch
	u.launchCancel = launchCancel
	uCfg := u.cfg
	vault := s.vault
	s.mu.Unlock()

	return s.launch(name, uCfg, vault, ch, launchCtx, launchCancel)
}

// launch resolves `secret://` maps, builds and starts the upstream transport
// outside `s.mu`, publishes the live handle (or cleans up if stopped mid-boot),
// and starts [Supervisor.watchExit].
func (s *Supervisor) launch(
	name string,
	uCfg config.UpstreamConfig,
	vault *secrets.Vault,
	startingCh chan struct{},
	launchCtx context.Context,
	launchCancel context.CancelFunc,
) error {
	failStart := func(err error) error {
		launchCancel()
		s.mu.Lock()
		if u, ok := s.upstreams[name]; ok && u.startingCh == startingCh {
			if !u.intentional {
				u.state = core.StateFailed
				u.lastError = err.Error()
			}
			u.launchErr = err
			u.startingCh = nil
			u.launchCancel = nil
		}
		s.mu.Unlock()
		close(startingCh)
		return err
	}

	resolvedEnv, err := resolveUpstreamMap(vault, uCfg.Env)
	if err != nil {
		return failStart(err)
	}
	resolvedHeaders, err := resolveUpstreamMap(vault, uCfg.Headers)
	if err != nil {
		return failStart(err)
	}

	if s.factory == nil {
		return failStart(errors.New("no transport factory configured"))
	}

	tr, err := s.factory(name, resolvedEnv, resolvedHeaders)
	if err != nil {
		return failStart(err)
	}

	if err := tr.Start(launchCtx); err != nil {
		return failStart(err)
	}

	digest := hashLaunchSpec(uCfg, resolvedEnv, resolvedHeaders)

	now := time.Now().UTC()
	s.mu.Lock()
	u, exists := s.upstreams[name]
	supCanceled := s.ctx != nil && s.ctx.Err() != nil
	stopped := !exists ||
		u.intentional ||
		u.startingCh != startingCh ||
		launchCtx.Err() != nil ||
		supCanceled
	if stopped {
		stopErr := fmt.Errorf("upstream %q stopped during start", name)
		if exists && u.startingCh == startingCh {
			u.launchErr = stopErr
			u.startingCh = nil
			u.launchCancel = nil
		}
		s.mu.Unlock()
		close(startingCh)
		launchCancel()
		_ = tr.Close()
		return stopErr
	}
	u.transport = tr
	u.cancel = launchCancel
	u.launchCancel = nil
	u.launchDigest = digest
	u.state = core.StateHealthy
	u.lastHealthyAt = &now
	u.lastUsedAt = time.Now()
	u.launchErr = nil
	u.startingCh = nil
	s.mu.Unlock()
	close(startingCh)

	go s.watchExit(name, tr)
	return nil
}

// watchExit monitors tr.Done() for unexpected process/transport exits, tracks
// sliding-window failures to trip into [core.StateFailed], or schedules an
// exponentially backed-off restart.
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

	// Prune failures outside window.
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
		u.lastError = fmt.Sprintf(
			"circuit breaker tripped (%d failures in %s): %s",
			len(u.failureTimes), window, errMsg,
		)
		s.mu.Unlock()
		return
	}

	u.state = core.StateDegraded
	u.restartCount++
	attempt := len(u.failureTimes)
	s.mu.Unlock()

	shift := attempt - 1
	if shift < 0 {
		shift = 0
	} else if shift > 5 {
		shift = 5
	}
	backoff := time.Duration(500*(1<<shift)) * time.Millisecond
	if backoff > 10*time.Second {
		backoff = 10 * time.Second
	}

	var sDone <-chan struct{}
	if s.ctx != nil {
		sDone = s.ctx.Done()
	}
	timer := time.NewTimer(backoff)
	defer timer.Stop()

	select {
	case <-sDone:
		return
	case <-timer.C:
		s.mu.Lock()
		u, stillExists := s.upstreams[name]
		supCanceled := s.ctx != nil && s.ctx.Err() != nil
		if !stillExists || u.state != core.StateDegraded || u.intentional || supCanceled {
			s.mu.Unlock()
			return
		}
		baseCtx := s.ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		launchCtx, launchCancel := context.WithCancel(baseCtx)
		ch := make(chan struct{})
		u.state = core.StateConnecting
		u.launchErr = nil
		u.startingCh = ch
		u.launchCancel = launchCancel
		uCfg := u.cfg
		vault := s.vault
		s.mu.Unlock()

		_ = s.launch(name, uCfg, vault, ch, launchCtx, launchCancel)
	}
}

// StopUpstream intentionally stops the named upstream, cancelling its runtime
// context, closing its transport, resetting `ToolCount` to 0, and moving it to
// [core.StateStopped] without triggering crash recovery.
//
// Called by [Supervisor.StopAll], [Supervisor.RestartUpstream], and
// `internal/daemon` (`StopUpstream` for `POST /v1/upstreams/{name}/stop`).
func (s *Supervisor) StopUpstream(name string) error {
	if s == nil {
		return errors.New("supervisor is nil")
	}
	s.mu.Lock()
	u, ok := s.upstreams[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("unknown upstream %q", name)
	}
	res := u.detachStoppedLocked()
	s.mu.Unlock()

	return res.close()
}

// RestartUpstream stops the named upstream, clears its circuit-breaker
// failure history, increments `RestartCount`, and starts it again.
//
// Called by `internal/daemon` (`RestartUpstream` for
// `POST /v1/upstreams/{name}/restart`).
func (s *Supervisor) RestartUpstream(ctx context.Context, name string) error {
	if s == nil {
		return errors.New("supervisor is nil")
	}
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
// and retry timers) and stops every managed upstream transport. Nil-receiver
// safe.
//
// Called by `internal/daemon` (`Daemon.Run`) during graceful shutdown and in
// test cleanups.
func (s *Supervisor) StopAll() {
	if s == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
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

// =============================================================================
// Reload & transport access
// =============================================================================

// Reload updates the active [secrets.Vault] and reconciles the managed
// upstream map against cfg: removed upstreams are stopped (outside `s.mu`)
// and deleted, surviving upstreams whose transport/sandbox/TLS/OAuth config or
// resolved `secret://` values changed are stopped (and queued for restart if
// `eager`), and newly added or stopped `eager` upstreams are started.
//
// Called by `internal/daemon` (`Daemon.Reload`) on `SIGHUP` or
// `POST /v1/reload`.
func (s *Supervisor) Reload(cfg *config.Config, vault *secrets.Vault) {
	if s == nil || cfg == nil {
		return
	}

	type digestResult struct {
		digest string
		ok     bool
	}
	digests := make(map[string]digestResult, len(cfg.Upstreams))
	for name, uCfg := range cfg.Upstreams {
		env, envErr := resolveUpstreamMap(vault, uCfg.Env)
		hdrs, hdrErr := resolveUpstreamMap(vault, uCfg.Headers)
		if envErr == nil && hdrErr == nil {
			digests[name] = digestResult{
				digest: hashLaunchSpec(uCfg, env, hdrs),
				ok:     true,
			}
		}
	}

	var toClose []closingResource
	var toStartEager []string

	s.mu.Lock()
	s.vault = vault

	for name, u := range s.upstreams {
		if _, exists := cfg.Upstreams[name]; !exists {
			res := u.detachStoppedLocked()
			if res.cancel != nil || res.launchCancel != nil || res.tr != nil {
				toClose = append(toClose, res)
			}
			delete(s.upstreams, name)
		}
	}

	for name, uCfg := range cfg.Upstreams {
		dRes := digests[name]
		if existing, exists := s.upstreams[name]; exists {
			existing.cfg = uCfg
			active := existing.transport != nil ||
				existing.state == core.StateHealthy ||
				existing.state == core.StateConnecting
			if active && (!dRes.ok || existing.launchDigest != dRes.digest) {
				res := existing.detachStoppedLocked()
				if res.cancel != nil || res.launchCancel != nil || res.tr != nil {
					toClose = append(toClose, res)
				}
				if uCfg.Lifecycle.Mode == "eager" {
					toStartEager = append(toStartEager, name)
				}
			} else if !active &&
				existing.state == core.StateStopped &&
				uCfg.Lifecycle.Mode == "eager" {
				toStartEager = append(toStartEager, name)
			}
		} else {
			s.upstreams[name] = &managedUpstream{
				name:  name,
				cfg:   uCfg,
				state: core.StateStopped,
			}
			if uCfg.Lifecycle.Mode == "eager" {
				toStartEager = append(toStartEager, name)
			}
		}
	}
	s.mu.Unlock()

	for _, res := range toClose {
		_ = res.close()
	}

	if len(toStartEager) > 0 && (s.ctx == nil || s.ctx.Err() == nil) {
		sort.Strings(toStartEager)
		for _, name := range toStartEager {
			go func(n string) {
				baseCtx := s.ctx
				if baseCtx == nil {
					baseCtx = context.Background()
				}
				_ = s.StartUpstream(baseCtx, n)
			}(name)
		}
	}
}

// GetTransport returns an active [transport.UpstreamTransport] for name,
// updating its `lastUsedAt` timestamp for idle reaping, waiting on in-flight
// `StateConnecting` launches, and auto-starting `on_demand` upstreams when
// stopped.
//
// Called by `internal/multiplexer` on `tools/list` and `tools/call`. Fails if
// name is unknown or in [core.StateFailed].
func (s *Supervisor) GetTransport(
	ctx context.Context,
	name string,
) (transport.UpstreamTransport, error) {
	if s == nil {
		return nil, errors.New("supervisor is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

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
		return nil, fmt.Errorf(
			"upstream %q is in FAILED state (run `outpost upstream restart %s`)",
			name, name,
		)
	}

	// Join an in-flight launch (including eager) or auto-start on_demand.
	if state == core.StateConnecting || mode == "" || mode == "on_demand" {
		if err := s.StartUpstream(ctx, name); err != nil {
			return nil, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if u, ok := s.upstreams[name]; ok && u.state == core.StateHealthy && u.transport != nil {
			u.lastUsedAt = time.Now()
			return u.transport, nil
		}
	}

	return nil, fmt.Errorf("upstream %q unavailable (state=%s)", name, state)
}

// =============================================================================
// Status, idle reaping & notifications
// =============================================================================

// Snapshot returns a name-sorted slice of [control.UpstreamStatus] describing
// every configured upstream's transport, state, PID, tool count, restart
// count, and health/error metadata.
//
// Called by `internal/daemon` (`Daemon.Status` and `Daemon.Upstreams`) to
// serve `GET /v1/status` and `GET /v1/upstreams`.
func (s *Supervisor) Snapshot() []control.UpstreamStatus {
	if s == nil {
		return nil
	}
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
		var healthyCopy *time.Time
		if u.lastHealthyAt != nil {
			ts := *u.lastHealthyAt
			healthyCopy = &ts
		}
		out = append(out, control.UpstreamStatus{
			Name:          u.name,
			Transport:     u.cfg.Transport,
			State:         u.state,
			PID:           pid,
			ToolCount:     u.toolCount,
			RestartCount:  u.restartCount,
			LastError:     u.lastError,
			LastHealthyAt: healthyCopy,
		})
	}
	return out
}

// UpstreamNames returns a sorted slice of all currently configured upstream
// names.
//
// Called by `internal/multiplexer` when handling `tools/list`.
func (s *Supervisor) UpstreamNames() []string {
	if s == nil {
		return nil
	}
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
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.upstreams[name]; ok {
		u.toolCount = count
	}
}

// reapIdleLoop periodically invokes [Supervisor.reapIdleOnce] until the
// supervisor context is canceled.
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

// reapIdleOnce atomically detaches `on_demand` upstreams whose `IdleTimeout`
// has elapsed under `s.mu` and closes their transports outside the lock.
func (s *Supervisor) reapIdleOnce() {
	now := time.Now()
	var toClose []closingResource

	s.mu.Lock()
	for _, u := range s.upstreams {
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
			toClose = append(toClose, u.detachStoppedLocked())
		}
	}
	s.mu.Unlock()

	for _, res := range toClose {
		_ = res.close()
	}
}

// BroadcastNotification forwards gateway-level JSON-RPC notifications (such
// as `notifications/roots/list_changed` or `notifications/progress`) to all
// currently [core.StateHealthy] upstreams.
//
// Called by `internal/multiplexer` (`HandleMessage`) on inbound client
// notifications.
func (s *Supervisor) BroadcastNotification(ctx context.Context, raw json.RawMessage) {
	if s == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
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

// =============================================================================
// Helpers
// =============================================================================

// resolveUpstreamMap expands `secret://` placeholders in in using vault,
// failing closed if a secret reference appears when vault is nil.
func resolveUpstreamMap(
	vault *secrets.Vault,
	in map[string]string,
) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if vault == nil {
		for k, v := range in {
			if strings.Contains(v, secrets.SecretPrefix) {
				return nil, fmt.Errorf(
					"secret reference in key %q requires an initialized vault", k,
				)
			}
		}
		return maps.Clone(in), nil
	}
	return vault.ResolveMap(in)
}

// hashLaunchSpec computes a SHA-256 digest over launch-critical upstream fields
// and resolved credentials so [Supervisor.Reload] detects config drift.
func hashLaunchSpec(
	uCfg config.UpstreamConfig,
	resolvedEnv, resolvedHeaders map[string]string,
) string {
	spec := struct {
		Transport     string
		Command       string
		Args          []string
		URL           string
		Sandbox       config.SandboxConfig
		AllowLoopback bool
		TLS           config.TLSConfig
		OAuth         *config.OAuthConfig
		Env           map[string]string
		Headers       map[string]string
	}{
		Transport:     uCfg.Transport,
		Command:       uCfg.Command,
		Args:          uCfg.Args,
		URL:           uCfg.URL,
		Sandbox:       uCfg.Sandbox,
		AllowLoopback: uCfg.AllowLoopback,
		TLS:           uCfg.TLS,
		OAuth:         uCfg.OAuth,
		Env:           resolvedEnv,
		Headers:       resolvedHeaders,
	}
	raw, _ := json.Marshal(spec)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
