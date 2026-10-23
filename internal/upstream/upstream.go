// Package upstream manages Outpost's client connections to the MCP servers it
// bridges. Each server runs an independent supervisor that connects, discovers
// its capabilities, caches its tool/prompt/resource lists, and reconnects or
// restarts according to policy.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential/resolver"
	"github.com/ADPer0705/outpost/internal/oauth"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/ADPer0705/outpost/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Status describes an upstream server's lifecycle state.
type Status string

const (
	StatusStopped    Status = "stopped"
	StatusConnecting Status = "connecting"
	StatusReady      Status = "ready"
	StatusDegraded   Status = "degraded"
)

const (
	connectTimeout = 30 * time.Second
	listTimeout    = 30 * time.Second
	minBackoff     = time.Second
	maxBackoff     = 30 * time.Second
	// stableThreshold is how long a connection must live before the backoff is
	// considered reset for the next failure.
	stableThreshold = 30 * time.Second
)

// Snapshot is an immutable view of one upstream server's state, suitable for
// building the agent-facing registry and for status reporting.
type Snapshot struct {
	Name              string
	Enabled           bool
	Transport         string
	Status            Status
	Error             string
	ServerInfo        *mcp.Implementation
	ProtocolVersion   string
	Instructions      string
	Capabilities      *mcp.ServerCapabilities
	Tools             []*mcp.Tool
	Prompts           []*mcp.Prompt
	Resources         []*mcp.Resource
	ResourceTemplates []*mcp.ResourceTemplate
	// DiscoveryErrors records capability kinds whose latest list call failed.
	// A failed list must not leave the previous definitions trusted as if the
	// upstream still advertised them.
	DiscoveryErrors map[string]string
	ConnectedAt     time.Time
	Restarts        int
	// SandboxMode and SandboxNetwork are effective for stdio servers and empty
	// for HTTP upstreams.
	SandboxMode    string
	SandboxNetwork string
}

// Manager owns every upstream connection.
type Manager struct {
	cfg     *config.Config
	cfgPath string
	log     *slog.Logger
	metrics *telemetry.Metrics
	bus     *telemetry.Bus
	creds   *resolver.Resolver

	lifecycleMu sync.Mutex
	cancel      context.CancelFunc

	changeMu sync.Mutex
	onChange func()

	mu    sync.RWMutex
	conns map[string]*ServerConn

	wg sync.WaitGroup
}

// NewManager builds a manager for the configured servers.
func NewManager(cfg *config.Config, log *slog.Logger, metrics *telemetry.Metrics, bus *telemetry.Bus) *Manager {
	m := &Manager{
		cfg:     cfg,
		log:     log,
		metrics: metrics,
		bus:     bus,
		conns:   make(map[string]*ServerConn),
	}
	for name, s := range cfg.Servers {
		if s == nil {
			continue
		}
		m.conns[name] = newServerConn(m, name, *s)
	}
	return m
}

// SetCredentials installs the runtime credential resolver. It must be called
// before Start so the first connection uses the credential-aware transport.
func (m *Manager) SetCredentials(creds *resolver.Resolver, cfgPath string) {
	m.creds = creds
	m.cfgPath = cfgPath
}

// SetOnChange registers a callback invoked whenever the aggregate registry may
// have changed (connect, disconnect, list change).
func (m *Manager) SetOnChange(fn func()) {
	m.changeMu.Lock()
	m.onChange = fn
	m.changeMu.Unlock()
}

func (m *Manager) notify() {
	m.changeMu.Lock()
	fn := m.onChange
	m.changeMu.Unlock()
	if fn != nil {
		fn()
	}
}

// Start launches a supervisor per enabled server. Start may be called once;
// call Stop to cancel the supervisors and wait for them to exit.
func (m *Manager) Start(ctx context.Context) {
	m.lifecycleMu.Lock()
	if m.cancel != nil {
		m.lifecycleMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.lifecycleMu.Unlock()

	for _, sc := range m.conns {
		if !sc.cfg.Enabled {
			sc.setStatus(StatusStopped)
			if m.metrics != nil {
				m.metrics.SetGauge("outpost_upstream_up", "Whether an upstream server is currently connected (1) or not (0).", telemetry.Labels{"server": sc.name}, 0)
			}
			continue
		}
		m.wg.Go(func() {
			sc.supervise(runCtx)
		})
	}
}

// Wait blocks until every supervisor has exited.
func (m *Manager) Wait() { m.wg.Wait() }

// WaitReady waits until every enabled server is ready, or timeout expires. It
// returns true when all enabled servers are ready (or none are enabled). It is
// used before accepting agents so the first tools/list already contains the
// upstream features, rather than only Outpost's builtins.
func (m *Manager) WaitReady(ctx context.Context, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready := true
		for _, snap := range m.Snapshot() {
			if snap.Enabled && snap.Status != StatusReady {
				ready = false
				break
			}
		}
		if ready {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-ticker.C:
		}
	}
}

// Refresh schedules a re-discovery of one upstream server.
func (m *Manager) Refresh(server string) error {
	m.mu.RLock()
	sc, ok := m.conns[server]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown server %q", server)
	}
	sc.triggerRefresh()
	return nil
}

// RefreshNow re-discovers one upstream server and waits for the lists to
// complete. It is used by the outpost_refresh tool so a following tools/list
// observes the new registry.
func (m *Manager) RefreshNow(ctx context.Context, server string) error {
	m.mu.RLock()
	sc, ok := m.conns[server]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown server %q", server)
	}
	if sc.getStatus() != StatusReady {
		return fmt.Errorf("server %q is not ready (%s)", server, sc.getStatus())
	}
	return sc.refresh(ctx)
}

// RefreshAllNow re-discovers every ready server and waits for completion.
func (m *Manager) RefreshAllNow(ctx context.Context) error {
	m.mu.RLock()
	conns := make([]*ServerConn, 0, len(m.conns))
	for _, sc := range m.conns {
		conns = append(conns, sc)
	}
	m.mu.RUnlock()
	var errs []error
	for _, sc := range conns {
		if sc.getStatus() != StatusReady {
			continue
		}
		if err := sc.refresh(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sc.name, err))
		}
	}
	return errors.Join(errs...)
}

// RefreshAll schedules a re-discovery of every connected upstream server.
func (m *Manager) RefreshAll() {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, sc := range m.conns {
		sc.triggerRefresh()
	}
}

// Stop cancels every supervisor, closes every connection, and waits for the
// supervisors to exit. It is safe to call after the context passed to Start has
// already been cancelled.
func (m *Manager) Stop() {
	m.lifecycleMu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, sc := range m.conns {
		sc.disconnect()
	}
	m.wg.Wait()
}

// Snapshot returns the state of every configured server, sorted by name.
func (m *Manager) Snapshot() []Snapshot {
	m.mu.RLock()
	conns := make([]*ServerConn, 0, len(m.conns))
	for _, sc := range m.conns {
		conns = append(conns, sc)
	}
	m.mu.RUnlock()

	out := make([]Snapshot, 0, len(conns))
	for _, sc := range conns {
		out = append(out, sc.snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Server returns the snapshot for one server.
func (m *Manager) Server(name string) (Snapshot, bool) {
	m.mu.RLock()
	sc, ok := m.conns[name]
	m.mu.RUnlock()
	if !ok {
		return Snapshot{}, false
	}
	return sc.snapshot(), true
}

// CallTool forwards a tool call to the owning upstream server.
func (m *Manager) CallTool(ctx context.Context, server string, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	sc, sess, err := m.session(server)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sc.callTimeout())
	defer cancel()
	result, err := sess.CallTool(ctx, params)
	return result, sc.callError(err)
}

// GetPrompt forwards a prompt request to the owning upstream server.
func (m *Manager) GetPrompt(ctx context.Context, server string, params *mcp.GetPromptParams) (*mcp.GetPromptResult, error) {
	sc, sess, err := m.session(server)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sc.callTimeout())
	defer cancel()
	result, err := sess.GetPrompt(ctx, params)
	return result, sc.callError(err)
}

// ReadResource forwards a resource read to the owning upstream server.
func (m *Manager) ReadResource(ctx context.Context, server string, params *mcp.ReadResourceParams) (*mcp.ReadResourceResult, error) {
	sc, sess, err := m.session(server)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sc.callTimeout())
	defer cancel()
	result, err := sess.ReadResource(ctx, params)
	return result, sc.callError(err)
}

// Complete forwards a completion request to the owning upstream server.
func (m *Manager) Complete(ctx context.Context, server string, params *mcp.CompleteParams) (*mcp.CompleteResult, error) {
	sc, sess, err := m.session(server)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sc.callTimeout())
	defer cancel()
	result, err := sess.Complete(ctx, params)
	return result, sc.callError(err)
}

// callError converts an upstream authorization failure into a safe agent-facing
// error and closes the session so the supervisor enters its degraded state. The
// operator hint is logged locally; agents do not receive token or client data.
func (sc *ServerConn) callError(err error) error {
	if err == nil || !errors.Is(err, oauth.ErrReauthRequired) {
		return err
	}
	sc.mgr.log.Warn("upstream authorization expired or was revoked",
		"server", sc.name,
		"hint", fmt.Sprintf("run outpost auth login %s", sc.name))
	go sc.disconnect()
	return fmt.Errorf("server %q requires reauthorization by the Outpost operator", sc.name)
}

func (m *Manager) session(server string) (*ServerConn, *mcp.ClientSession, error) {
	m.mu.RLock()
	sc, ok := m.conns[server]
	m.mu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("unknown server %q", server)
	}
	sess := sc.getSession()
	if sess == nil {
		return nil, nil, fmt.Errorf("server %q is not connected (%s)", server, sc.getStatus())
	}
	return sc, sess, nil
}

// --- ServerConn ---------------------------------------------------------

// ServerConn supervises a single upstream server.
type ServerConn struct {
	mgr  *Manager
	name string
	cfg  config.Server

	refreshReq chan struct{}
	refreshMu  sync.Mutex

	mu           sync.RWMutex
	status       Status
	err          error
	client       *mcp.Client
	session      *mcp.ClientSession
	cancel       context.CancelFunc
	tools        []*mcp.Tool
	prompts      []*mcp.Prompt
	resources    []*mcp.Resource
	templates    []*mcp.ResourceTemplate
	discoveryErr map[string]string
	connectedAt  time.Time
	restarts     int
	capabilities *mcp.ServerCapabilities
	serverInfo   *mcp.Implementation
	protocolVer  string
	instructions string
}

func newServerConn(m *Manager, name string, cfg config.Server) *ServerConn {
	return &ServerConn{
		mgr:        m,
		name:       name,
		cfg:        cfg,
		refreshReq: make(chan struct{}, 1),
		status:     StatusStopped,
	}
}

func (sc *ServerConn) callTimeout() time.Duration {
	if sc.cfg.Timeout.Std() > 0 {
		return sc.cfg.Timeout.Std()
	}
	return 60 * time.Second
}

func (sc *ServerConn) getStatus() Status {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.status
}

func (sc *ServerConn) getSession() *mcp.ClientSession {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	if sc.status != StatusReady {
		return nil
	}
	return sc.session
}

func (sc *ServerConn) setStatus(s Status) {
	sc.mu.Lock()
	sc.status = s
	sc.mu.Unlock()
	if sc.mgr.metrics != nil {
		v := 0.0
		if s == StatusReady {
			v = 1
		}
		sc.mgr.metrics.SetGauge("outpost_upstream_up",
			"Whether an upstream server is currently connected (1) or not (0).",
			telemetry.Labels{"server": sc.name}, v)
	}
	if sc.mgr.bus != nil {
		sc.mgr.bus.Publish(telemetry.EventUpstreamState, map[string]any{"server": sc.name, "status": string(s)})
	}
}

// supervise runs the connect/listen/restart loop until ctx is cancelled or the
// restart policy says stop.
func (sc *ServerConn) supervise(ctx context.Context) {
	pumpCtx, stopPump := context.WithCancel(ctx)
	defer stopPump()
	go sc.refreshPump(pumpCtx)

	backoff := minBackoff
	for {
		if ctx.Err() != nil {
			sc.disconnect()
			sc.setStatus(StatusStopped)
			sc.mgr.notify()
			return
		}

		sc.setStatus(StatusConnecting)
		sc.mgr.notify()

		start := time.Now()
		if err := sc.connectAndDiscover(ctx); err != nil {
			sc.setError(err)
			if ctx.Err() != nil {
				sc.setStatus(StatusStopped)
				sc.mgr.notify()
				return
			}
			sc.setStatus(StatusDegraded)
			sc.mgr.notify()
			sc.mgr.log.Warn("upstream connection failed", "server", sc.name, "error", err)
			if !sc.shouldRestart(false) {
				sc.setStatus(StatusStopped)
				sc.mgr.notify()
				return
			}
			sc.incrementRestarts()
			if !sleepCtx(ctx, backoff) {
				sc.setStatus(StatusStopped)
				sc.mgr.notify()
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}

		sc.setError(nil)
		sc.mu.Lock()
		sc.connectedAt = time.Now()
		sc.mu.Unlock()

		sc.setStatus(StatusReady)
		sc.mgr.notify()
		sc.mgr.log.Info("upstream connected",
			"server", sc.name,
			"transport", sc.cfg.Transport,
			"protocol", sc.protocolVersion(),
		)

		// Block until the session ends (crash, transport error, or shutdown).
		sess := sc.currentSession()
		var waitErr error
		if sess != nil {
			waitErr = sess.Wait()
		}
		lifetime := time.Since(start)
		sc.disconnect()
		sc.setError(waitErr)
		sc.setStatus(StatusDegraded)
		sc.mgr.notify()
		if ctx.Err() != nil {
			sc.setStatus(StatusStopped)
			return
		}
		sc.mgr.log.Warn("upstream disconnected",
			"server", sc.name, "error", waitErr, "lifetime", lifetime.Round(time.Millisecond))

		cleanExit := waitErr == nil
		if !sc.shouldRestart(cleanExit) {
			sc.setStatus(StatusStopped)
			sc.mgr.notify()
			return
		}
		sc.incrementRestarts()
		if lifetime >= stableThreshold {
			backoff = minBackoff
		} else {
			backoff = nextBackoff(backoff)
		}
		if !sleepCtx(ctx, backoff) {
			sc.setStatus(StatusStopped)
			sc.mgr.notify()
			return
		}
	}
}

// connectAndDiscover establishes the MCP session and populates the registry
// before the upstream can be advertised as ready. A failed initial discovery is
// treated as a failed connection attempt so the supervisor retries according to
// its restart policy instead of publishing an empty registry as ready.
func (sc *ServerConn) connectAndDiscover(ctx context.Context) error {
	if err := sc.connect(ctx); err != nil {
		return err
	}
	if err := sc.refresh(ctx); err != nil {
		sc.disconnect()
		return fmt.Errorf("initial discovery failed: %w", err)
	}
	return nil
}

// connect establishes and initializes the MCP session.
func (sc *ServerConn) connect(ctx context.Context) error {
	client := mcp.NewClient(
		&mcp.Implementation{Name: "outpost", Version: version.Version},
		&mcp.ClientOptions{
			Logger: telemetry.WithMinLevel(sc.mgr.log, slog.LevelWarn),
			// Transparent proxy behavior: return input-required results to the
			// agent instead of trying to fulfill them locally. Outpost has no
			// elicitation/sampling handlers to answer them.
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
			// Explicit empty capabilities: Outpost does not implement the
			// deprecated roots/sampling/elicitation features.
			Capabilities:               &mcp.ClientCapabilities{},
			ToolListChangedHandler:     func(context.Context, *mcp.ToolListChangedRequest) { sc.triggerRefresh() },
			PromptListChangedHandler:   func(context.Context, *mcp.PromptListChangedRequest) { sc.triggerRefresh() },
			ResourceListChangedHandler: func(context.Context, *mcp.ResourceListChangedRequest) { sc.triggerRefresh() },
			LoggingMessageHandler: func(_ context.Context, req *mcp.LoggingMessageRequest) {
				sc.mgr.log.Debug("upstream log", "server", sc.name, "level", req.Params.Level, "message", fmt.Sprint(req.Params.Data))
			},
		},
	)

	transport, err := buildTransport(ctx, sc.name, sc.cfg, sc.mgr.creds, sc.mgr.cfgPath, sc.mgr.cfg.Sandbox, sc.mgr.log)
	if err != nil {
		return err
	}

	sessCtx, cancel := context.WithCancel(ctx)
	type result struct {
		sess *mcp.ClientSession
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		sess, err := client.Connect(sessCtx, transport, nil)
		ch <- result{sess, err}
	}()

	select {
	case <-ctx.Done():
		cancel()
		return ctx.Err()
	case <-time.After(connectTimeout):
		cancel()
		return fmt.Errorf("connection timed out after %s", connectTimeout)
	case r := <-ch:
		if r.err != nil {
			cancel()
			return r.err
		}
		sc.mu.Lock()
		sc.client = client
		sc.session = r.sess
		sc.cancel = cancel
		// A new session starts a new discovery generation. Do not let
		// definitions from the old session remain visible while fresh lists
		// are fetched.
		sc.tools = nil
		sc.prompts = nil
		sc.resources = nil
		sc.templates = nil
		sc.discoveryErr = nil
		if init := r.sess.InitializeResult(); init != nil {
			sc.capabilities = init.Capabilities
			sc.serverInfo = init.ServerInfo
			sc.protocolVer = init.ProtocolVersion
			sc.instructions = init.Instructions
		}
		sc.mu.Unlock()
		return nil
	}
}

// disconnect tears down the current session if any.
func (sc *ServerConn) disconnect() {
	sc.mu.Lock()
	sess := sc.session
	cancel := sc.cancel
	sc.session = nil
	sc.client = nil
	sc.cancel = nil
	sc.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
	if cancel != nil {
		cancel()
	}
}

func (sc *ServerConn) currentSession() *mcp.ClientSession {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.session
}

func (sc *ServerConn) protocolVersion() string {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.protocolVer
}

func (sc *ServerConn) setError(err error) {
	sc.mu.Lock()
	sc.err = err
	sc.mu.Unlock()
}

func (sc *ServerConn) incrementRestarts() {
	sc.mu.Lock()
	sc.restarts++
	sc.mu.Unlock()
}

// triggerRefresh schedules an asynchronous re-list of this server's features.
// It is safe to call from client notification handlers.
func (sc *ServerConn) triggerRefresh() {
	select {
	case sc.refreshReq <- struct{}{}:
	default:
	}
}

func (sc *ServerConn) refreshPump(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-sc.refreshReq:
			_ = sc.refresh(ctx)
		}
	}
}

// refresh re-lists tools, prompts and resources from the upstream. It is
// serialized per connection so an old, slow list cannot overwrite a newer one.
func (sc *ServerConn) refresh(ctx context.Context) error {
	sc.refreshMu.Lock()
	defer sc.refreshMu.Unlock()

	sc.mu.RLock()
	sess := sc.session
	caps := sc.capabilities
	sc.mu.RUnlock()
	if sess == nil {
		return ErrNotConnected
	}
	if caps == nil {
		caps = &mcp.ServerCapabilities{}
	}

	callCtx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()

	var (
		tools     []*mcp.Tool
		prompts   []*mcp.Prompt
		resources []*mcp.Resource
		templates []*mcp.ResourceTemplate
		coreErrs  []error
		optional  []error
	)
	discoveryErrors := make(map[string]string)

	if caps.Tools != nil {
		for t, e := range sess.Tools(callCtx, nil) {
			if e != nil {
				// Discard a partial list: the definitions are not a complete
				// inventory and must never be treated as authoritative.
				tools = nil
				discoveryErrors["tool"] = e.Error()
				coreErrs = append(coreErrs, fmt.Errorf("list tools: %w", e))
				break
			}
			if t != nil {
				tools = append(tools, t)
			}
		}
	}
	if caps.Prompts != nil {
		for p, e := range sess.Prompts(callCtx, nil) {
			if e != nil {
				prompts = nil
				discoveryErrors["prompt"] = e.Error()
				coreErrs = append(coreErrs, fmt.Errorf("list prompts: %w", e))
				break
			}
			if p != nil {
				prompts = append(prompts, p)
			}
		}
	}
	if caps.Resources != nil {
		for r, e := range sess.Resources(callCtx, nil) {
			if e != nil {
				resources = nil
				discoveryErrors["resource"] = e.Error()
				coreErrs = append(coreErrs, fmt.Errorf("list resources: %w", e))
				break
			}
			if r != nil {
				resources = append(resources, r)
			}
		}
		for t, e := range sess.ResourceTemplates(callCtx, nil) {
			if e != nil {
				// Resource templates are optional in practice even when an
				// upstream advertises the resources capability. Keep the
				// resources we already listed rather than dropping the whole
				// registry because templates/list is unsupported. The failed
				// template list is still marked incomplete so capability
				// integrity never treats it as an empty authoritative list.
				templates = nil
				discoveryErrors["template"] = e.Error()
				optional = append(optional, fmt.Errorf("list resource templates: %w", e))
				sc.mgr.log.Warn("upstream resource templates unavailable",
					"server", sc.name, "error", e)
				break
			}
			if t != nil {
				templates = append(templates, t)
			}
		}
	}

	allErr := errors.Join(append(append([]error(nil), coreErrs...), optional...)...)
	sc.mu.Lock()
	sc.tools = tools
	sc.prompts = prompts
	sc.resources = resources
	sc.templates = templates
	sc.discoveryErr = discoveryErrors
	sc.err = allErr
	sc.mu.Unlock()
	sc.mgr.notify()

	if len(coreErrs) > 0 {
		err := errors.Join(coreErrs...)
		sc.mgr.log.Warn("upstream refresh failed", "server", sc.name, "error", err)
		return err
	}
	sc.mgr.log.Debug("upstream registry refreshed",
		"server", sc.name,
		"tools", len(tools),
		"prompts", len(prompts),
		"resources", len(resources),
		"templates", len(templates),
	)
	return nil
}

// shouldRestart decides whether to reconnect after a disconnect.
func (sc *ServerConn) shouldRestart(cleanExit bool) bool {
	switch sc.cfg.Restart {
	case config.RestartAlways:
		return true
	case config.RestartNever:
		return false
	default: // on-failure
		return !cleanExit
	}
}

func (sc *ServerConn) snapshot() Snapshot {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	s := Snapshot{
		Name:              sc.name,
		Enabled:           sc.cfg.Enabled,
		Transport:         sc.cfg.Transport,
		Status:            sc.status,
		ServerInfo:        sc.serverInfo,
		ProtocolVersion:   sc.protocolVer,
		Instructions:      sc.instructions,
		Capabilities:      sc.capabilities,
		Tools:             sc.tools,
		Prompts:           sc.prompts,
		Resources:         sc.resources,
		ResourceTemplates: sc.templates,
		DiscoveryErrors:   cloneStringMap(sc.discoveryErr),
		ConnectedAt:       sc.connectedAt,
		Restarts:          sc.restarts,
	}
	if sc.err != nil {
		s.Error = sc.err.Error()
	}
	if sc.cfg.Transport == config.TransportStdio {
		var global config.Sandbox
		if sc.mgr != nil {
			global = sc.mgr.cfg.Sandbox
		}
		effective := sandbox.EffectiveFrom(global, &sc.cfg)
		s.SandboxMode = effective.Mode
		s.SandboxNetwork = effective.Network
	}
	return s
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > maxBackoff {
		d = maxBackoff
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// ErrNotConnected is returned when an operation targets an offline server.
var ErrNotConnected = errors.New("upstream not connected")
