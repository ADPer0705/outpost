// Package server wires the configuration into a running Outpost instance: the
// upstream manager, the agent-facing gateway, the interceptor chain and the
// observability sinks, served over Streamable HTTP or stdio.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/agent"
	"github.com/ADPer0705/outpost/internal/capability"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential/resolver"
	"github.com/ADPer0705/outpost/internal/gateway"
	"github.com/ADPer0705/outpost/internal/health"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/security"
	"github.com/ADPer0705/outpost/internal/security/detector/worker"
	"github.com/ADPer0705/outpost/internal/security/mcpguard"
	"github.com/ADPer0705/outpost/internal/security/models"
	"github.com/ADPer0705/outpost/internal/security/ocr"
	"github.com/ADPer0705/outpost/internal/telemetry"
	"github.com/ADPer0705/outpost/internal/upstream"
	"github.com/ADPer0705/outpost/internal/version"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// periodicRefresh is a safety net for upstreams that do not implement
// list-changed notifications.
const periodicRefresh = 5 * time.Minute

// securityProbeInterval is how often Outpost re-checks the prompt-injection
// detector's health after startup. Scans fail closed in between probes.
const securityProbeInterval = 30 * time.Second

// Server is a running Outpost instance.
type Server struct {
	cfg     *config.Config
	cfgPath string

	log     *slog.Logger
	closers []func() error

	metrics   *telemetry.Metrics
	bus       *telemetry.Bus
	audit     *telemetry.Audit
	manager   *upstream.Manager
	gateway   *gateway.Gateway
	verifier  *agent.Verifier
	inspector *security.Inspector
	sandbox   *sandbox.HostStatus

	httpServer *http.Server
}

// New builds a server from configuration. The caller owns closing the returned
// server via Run's lifecycle.
func New(cfg *config.Config, cfgPath string) (*Server, error) {
	cfg = cfg.Expanded()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid expanded config: %w", err)
	}
	if err := validateHTTPPaths(cfg); err != nil {
		return nil, err
	}
	if err := cfg.ValidateOAuthTokenPaths(cfgPath); err != nil {
		return nil, err
	}
	creds, err := resolver.New(cfg, cfgPath)
	if err != nil {
		return nil, err
	}
	preflightCtx, preflightCancel := context.WithTimeout(context.Background(), 10*time.Second)
	preflightErr := creds.Preflight(preflightCtx)
	preflightCancel()
	if preflightErr != nil {
		return nil, fmt.Errorf("resolving upstream credentials: %w", preflightErr)
	}
	var sandboxHost *sandbox.HostStatus
	if sandbox.AnyEnabled(cfg) {
		status, err := sandbox.Preflight()
		if err != nil {
			return nil, fmt.Errorf("stdio sandbox preflight: %w", err)
		}
		sandboxHost = &status
	}
	verifier, err := agent.NewVerifier(cfg)
	if err != nil {
		return nil, err
	}
	logOut := os.Stderr
	if !cfg.Listen.Stdio {
		logOut = os.Stdout
	}
	log, logCloser, err := telemetry.NewLoggerTo(logOut, cfg.Logging.Level, cfg.Logging.Format, cfg.Logging.File)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:      cfg,
		cfgPath:  cfgPath,
		log:      log,
		metrics:  telemetry.NewMetrics(),
		bus:      telemetry.NewBus(),
		verifier: verifier,
		sandbox:  sandboxHost,
	}
	if logCloser != nil {
		s.closers = append(s.closers, logCloser.Close)
	}
	if sandboxHost != nil {
		log.Info("stdio sandbox preflight passed",
			"backend", "bubblewrap",
			"bubblewrap", sandboxHost.BwrapVersion,
			"landlock_abi", sandboxHost.LandlockABI,
			"cgroup", sandboxHost.Cgroup)
	}
	for _, name := range cfg.ServerNames() {
		server := cfg.Servers[name]
		if server == nil || !server.Enabled || server.Transport != config.TransportStdio {
			continue
		}
		effective := sandbox.Effective(cfg, server)
		if effective.Mode == config.SandboxModeOff {
			log.Warn("stdio server is running without an OS sandbox", "server", name)
		} else if effective.Network == config.SandboxNetworkHost {
			log.Warn("stdio sandbox uses the host network", "server", name)
		}
	}

	auditPath, err := cfg.AuditPath(cfgPath)
	if err != nil {
		s.closeAll()
		return nil, err
	}
	audit, err := telemetry.OpenAudit(auditPath)
	if err != nil {
		s.closeAll()
		return nil, err
	}
	s.audit = audit
	s.closers = append(s.closers, audit.Close)

	resolved, err := models.Resolve(
		cfg.Security.PromptInjection.Model,
		cfg.Security.PromptInjection.Variant,
		cfg.Security.PromptInjection.ModelDir,
	)
	if err != nil {
		s.closeAll()
		return nil, fmt.Errorf("security: %w", err)
	}
	log.Debug("prompt-injection model resolved",
		"model", resolved.Model.ID,
		"variant", resolved.Variant.Name,
		"dir", resolved.Dir)
	detector, err := worker.New(worker.Config{
		ModelPath:     resolved.ModelPath,
		TokenizerPath: resolved.TokenizerPath,
		Model:         resolved.Model.ID,
		Revision:      resolved.Model.Revision,
		Labels:        resolved.Model.Labels,
		MaxTokens:     resolved.Model.MaxTokens,
		Window:        resolved.Model.Window,
		Overlap:       resolved.Model.Overlap,
		Batch:         resolved.Model.Batch,
		Timeout:       cfg.Security.PromptInjection.Timeout.Std(),
		Logger:        log,
	})
	if err != nil {
		s.closeAll()
		return nil, fmt.Errorf("security: %w", err)
	}
	s.closers = append(s.closers, detector.Close)
	var extractor security.ImageExtractor
	if cfg.Security.OCR.Enabled {
		tesseract, err := ocr.New(cfg.Security.OCR.Command, cfg.Security.OCR.Languages, cfg.Security.OCR.Timeout.Std())
		if err != nil {
			s.closeAll()
			return nil, fmt.Errorf("security OCR: %w", err)
		}
		if err := tesseract.Check(); err != nil {
			s.closeAll()
			return nil, fmt.Errorf("security OCR: %w", err)
		}
		extractor = tesseract
	}
	inspector, err := security.NewInspector(security.InspectorOptions{Detector: detector, OCR: extractor})
	if err != nil {
		s.closeAll()
		return nil, fmt.Errorf("security: %w", err)
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), cfg.Security.PromptInjection.ProbeTimeout.Std())
	probeErr := inspector.Probe(probeCtx)
	probeCancel()
	if probeErr != nil {
		s.closeAll()
		return nil, fmt.Errorf("mandatory prompt-injection detector unavailable: %w", probeErr)
	}
	s.inspector = inspector
	status := inspector.Status()
	log.Info("prompt-injection security enabled",
		"detector", status.Detector,
		"model", status.Model,
		"revision", status.Revision,
		"labels", status.Labels,
		"ocr_enabled", status.OCRConfigured)
	scanner := mcpguard.New(inspector)

	// Security runs before audit so the audit record contains the final
	// enforcement verdict. Prompt-injection protection is never optional.
	chain := interceptor.New(
		interceptor.NewSecurity(scanner, s.metrics, s.bus, log),
		interceptor.NewAudit(audit, s.metrics, log),
	)
	capabilityDir, err := capability.DirForConfig(cfgPath)
	if err != nil {
		s.closeAll()
		return nil, err
	}
	integrity := capability.NewManager(
		capabilityDir,
		cfg.Security.CapabilityIntegrity.Mode,
		cfg.Security.CapabilityIntegrity.InitialTrust,
	)
	if cfg.Security.CapabilityIntegrity.Mode == config.CapabilityModeObserve {
		log.Warn("capability integrity is in observe mode; untrusted changes will be exposed")
	}
	log.Info("capability integrity configured",
		"mode", cfg.Security.CapabilityIntegrity.Mode,
		"initial_trust", cfg.Security.CapabilityIntegrity.InitialTrust,
		"dir", capabilityDir)
	s.manager = upstream.NewManager(cfg, log, s.metrics, s.bus)
	s.manager.SetCredentials(creds, cfgPath)
	s.gateway = gateway.New(cfg, s.manager, log, s.metrics, s.bus, chain, scanner, integrity, audit)
	if cfg.Authorization.Default == config.AuthorizationAllow {
		log.Warn("authorization default is allow; principals can use upstream capabilities without an explicit rule")
	}
	s.manager.SetOnChange(s.gateway.Refresh)
	s.updateSecurityGauge()

	if !s.cfg.Listen.Stdio && !s.verifier.Enabled() {
		log.Warn("no agents configured: the HTTP interface is unauthenticated")
	}
	return s, nil
}

// validateHTTPPaths rejects duplicate HTTP routes, which would make
// http.ServeMux panic while the server is starting.
func validateHTTPPaths(cfg *config.Config) error {
	if cfg.Listen.Stdio {
		return nil
	}
	type namedPath struct {
		name string
		path string
	}
	paths := []namedPath{
		{"mcp path", cfg.Listen.Path},
		{"health path", health.Path},
		{"events path", "/events"},
	}
	if cfg.Metrics.Enabled {
		paths = append(paths, namedPath{"metrics path", cfg.Metrics.Path})
	}
	seen := make(map[string]string, len(paths))
	for _, p := range paths {
		if p.path == "" || !strings.HasPrefix(p.path, "/") {
			return fmt.Errorf("%s %q must start with /", p.name, p.path)
		}
		if strings.ContainsAny(p.path, " \t\r\n{}?#") {
			return fmt.Errorf("%s %q must be a static path without whitespace, wildcards, query, or fragment", p.name, p.path)
		}
		if previous, ok := seen[p.path]; ok {
			return fmt.Errorf("%s %q conflicts with %s", p.name, p.path, previous)
		}
		seen[p.path] = p.name
	}
	return nil
}

// Log returns the server's logger.
func (s *Server) Log() *slog.Logger { return s.log }

// Run starts serving and blocks until ctx is cancelled or a fatal error occurs.
func (s *Server) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)

	s.manager.Start(runCtx)
	go s.securityHealthLoop(runCtx)
	if !s.manager.WaitReady(runCtx, 5*time.Second) {
		s.log.Warn("starting before all enabled upstreams are ready")
	}
	// Publish the current registry before the first agent can list it. The
	// manager normally notifies us during startup; this is a final barrier.
	s.gateway.Refresh()
	go s.periodicRefreshLoop(runCtx)

	if s.cfg.Listen.Stdio {
		s.log.Info("serving MCP over stdio", "protocolVersions", mcp.SupportedProtocolVersions())
		err := s.gateway.Server().Run(runCtx, &mcp.StdioTransport{})
		cancel()
		s.shutdown()
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}

	err := s.serveHTTP(runCtx)
	cancel()
	s.shutdown()
	return err
}

func (s *Server) serveHTTP(ctx context.Context) error {
	handler := mcp.NewStreamableHTTPHandler(
		func(r *http.Request) *mcp.Server {
			if info := auth.TokenInfoFromContext(r.Context()); info != nil {
				name, _ := info.Extra["agent"].(string)
				if name == "" {
					name = info.UserID
				}
				if server := s.gateway.AgentServer(name); server != nil {
					return server
				}
				// A verified token that does not map to a configured agent must
				// not fall through to the anonymous view.
				s.log.Warn("verified token has no configured agent view", "agent", name)
				return s.gateway.DeniedServer()
			}
			return s.gateway.AnonymousServer()
		},
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			PropagateRequestCancellation: true,
			Logger:                       s.log,
		},
	)

	mux := http.NewServeMux()
	mux.Handle(s.cfg.Listen.Path, s.verifier.Middleware()(handler))
	mux.HandleFunc(health.Path, s.handleHealth)
	mux.HandleFunc("/events", s.handleEvents)
	if s.cfg.Metrics.Enabled {
		mux.HandleFunc(s.cfg.Metrics.Path, s.handleMetrics)
	}

	ln, err := net.Listen("tcp", s.cfg.Listen.HTTP)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", s.cfg.Listen.HTTP, err)
	}

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	s.log.Info("outpost listening",
		"addr", ln.Addr().String(),
		"path", s.cfg.Listen.Path,
		"metrics", s.cfg.Metrics.Enabled,
		"protocolVersions", mcp.SupportedProtocolVersions(),
		"version", version.String(),
	)

	errCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) securityHealthLoop(ctx context.Context) {
	ticker := time.NewTicker(securityProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeCtx, cancel := context.WithTimeout(ctx, s.cfg.Security.PromptInjection.ProbeTimeout.Std())
			err := s.inspector.Probe(probeCtx)
			cancel()
			s.updateSecurityGauge()
			if err != nil {
				s.log.Warn("prompt-injection detector probe failed; scans will fail closed", "error", err)
			}
		}
	}
}

func (s *Server) updateSecurityGauge() {
	if s.metrics == nil || s.inspector == nil {
		return
	}
	status := s.inspector.Status()
	value := 0.0
	if status.OK {
		value = 1
	}
	s.metrics.SetGauge("outpost_security_detector_up",
		"Whether the mandatory prompt-injection detector is healthy.",
		telemetry.Labels{"detector": status.Detector}, value)
}

func (s *Server) securityHealth() *health.Security {
	sandboxStatus := s.sandboxHealth()
	if s.inspector == nil {
		return &health.Security{
			Status: health.StatusDegraded,
			PromptInjection: health.Detector{
				Status: health.StatusDegraded,
				Error:  "security inspector is not configured",
			},
			OCR:     health.OCR{Status: "disabled"},
			Sandbox: sandboxStatus,
		}
	}
	status := s.inspector.Status()
	promptStatus := health.StatusOK
	securityStatus := health.StatusOK
	if !status.OK {
		promptStatus = health.StatusDegraded
		securityStatus = health.StatusDegraded
	}
	if status.CheckedAt.IsZero() {
		promptStatus = health.StatusStarting
		securityStatus = health.StatusStarting
	}
	ocrStatus := health.OCR{Status: "disabled", Enabled: status.OCRConfigured}
	if status.OCRConfigured {
		ocrStatus.Status = health.StatusOK
		if !status.OCRReady {
			ocrStatus.Status = health.StatusDegraded
			ocrStatus.Error = status.OCRError
			securityStatus = health.StatusDegraded
		}
	}
	if sandboxStatus.Status == health.StatusDegraded {
		securityStatus = health.StatusDegraded
	}
	return &health.Security{
		Status: securityStatus,
		PromptInjection: health.Detector{
			Status:    promptStatus,
			Detector:  status.Detector,
			Model:     status.Model,
			Revision:  status.Revision,
			Labels:    status.Labels,
			CheckedAt: status.CheckedAt,
			Error:     status.Error,
		},
		OCR:     ocrStatus,
		Sandbox: sandboxStatus,
	}
}

// sandboxHealth summarizes the effective policy for enabled stdio upstreams.
func (s *Server) sandboxHealth() health.Sandbox {
	result := health.Sandbox{Status: health.StatusNotConfigured}
	if s.cfg == nil {
		return result
	}
	for _, name := range s.cfg.ServerNames() {
		server := s.cfg.Servers[name]
		if server == nil || !server.Enabled || server.Transport != config.TransportStdio {
			continue
		}
		if sandbox.Effective(s.cfg, server).Mode == config.SandboxModeEnforce {
			result.Enforced++
		} else {
			result.Disabled++
		}
	}
	switch {
	case result.Enforced == 0 && result.Disabled == 0:
		return result
	case result.Enforced == 0:
		result.Status = health.StatusDisabled
		return result
	case s.sandbox == nil:
		result.Status = health.StatusDegraded
		result.Error = "sandbox preflight did not run"
		return result
	default:
		result.Status = health.StatusOK
		result.Backend = "bubblewrap"
		result.Version = s.sandbox.BwrapVersion
		result.LandlockABI = s.sandbox.LandlockABI
		result.Cgroup = s.sandbox.Cgroup
		return result
	}
}

func (s *Server) periodicRefreshLoop(ctx context.Context) {
	ticker := time.NewTicker(periodicRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.manager.RefreshAll()
		}
	}
}

func (s *Server) shutdown() {
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.httpServer.Shutdown(ctx)
		cancel()
	}
	s.manager.Stop()
	s.closeAll()
}

func (s *Server) closeAll() {
	for _, closeFn := range slices.Backward(s.closers) {
		_ = closeFn()
	}
}

// buildHealthResponse maps upstream snapshots to the health wire contract.
// Disabled servers are counted separately and do not affect aggregate health.
func buildHealthResponse(snaps []upstream.Snapshot, securityStatus ...*health.Security) health.Response {
	resp := health.Response{
		Service: "outpost",
		Version: version.String(),
		Total:   len(snaps),
	}
	resp.Upstreams = make([]health.Upstream, 0, len(snaps))

	degraded := false
	starting := false
	if len(securityStatus) > 0 && securityStatus[0] != nil {
		resp.Security = securityStatus[0]
		switch securityStatus[0].Status {
		case health.StatusDegraded:
			degraded = true
		case health.StatusStarting:
			starting = true
		}
	}
	for _, sn := range snaps {
		if sn.Enabled {
			resp.Enabled++
			if sn.Status == upstream.StatusReady {
				resp.Ready++
			} else if sn.Status == upstream.StatusConnecting {
				starting = true
			} else {
				degraded = true
			}
		} else {
			resp.Disabled++
		}
		resp.Upstreams = append(resp.Upstreams, health.Upstream{
			Name:              sn.Name,
			Enabled:           sn.Enabled,
			Transport:         sn.Transport,
			Status:            string(sn.Status),
			Tools:             len(sn.Tools),
			Prompts:           len(sn.Prompts),
			Resources:         len(sn.Resources),
			ResourceTemplates: len(sn.ResourceTemplates),
			Restarts:          sn.Restarts,
			Error:             sn.Error,
			SandboxMode:       sn.SandboxMode,
			SandboxNetwork:    sn.SandboxNetwork,
		})
	}

	switch {
	case degraded:
		resp.Status = health.StatusDegraded
	case starting:
		resp.Status = health.StatusStarting
	case resp.Enabled == 0 || resp.Ready == resp.Enabled:
		resp.Status = health.StatusOK
	default:
		resp.Status = health.StatusDegraded
	}
	return resp
}

func (s *Server) healthSnapshots() []upstream.Snapshot {
	snaps := s.manager.Snapshot()
	for i := range snaps {
		if snaps[i].Error != "" {
			snaps[i].Error = s.gateway.SafeServerError(snaps[i].Name)
		}
	}
	return snaps
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	resp := buildHealthResponse(s.healthSnapshots(), s.securityHealth())
	applyCapabilityHealth(&resp, s.gateway.CapabilityStates())
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.log.Warn("writing health response", "error", err)
	}
}

// applyCapabilityHealth decorates the health wire response with the latest
// per-server integrity state. Pending enforced changes degrade aggregate health
// so an operator notices that part of an upstream is quarantined.
func applyCapabilityHealth(resp *health.Response, states map[string]capability.State) {
	if resp == nil || len(states) == 0 {
		return
	}
	degraded := false
	for i := range resp.Upstreams {
		state, ok := states[resp.Upstreams[i].Name]
		if !ok {
			continue
		}
		up := &resp.Upstreams[i]
		up.CapabilityStatus = state.Status
		up.CapabilityMode = state.Mode
		up.CapabilityPending = state.Pending
		up.CapabilityRemoved = state.Removed
		if state.Status == capability.StatusError {
			up.CapabilityError = state.Error
			degraded = true
		}
		if state.Status == capability.StatusPending && state.Mode != capability.ModeObserve {
			degraded = true
		}
	}
	if degraded {
		resp.Status = health.StatusDegraded
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err := s.metrics.WritePrometheus(w); err != nil {
		s.log.Warn("writing metrics", "error", err)
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher.Flush()

	ch, cancel := s.bus.Subscribe(128)
	defer cancel()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
