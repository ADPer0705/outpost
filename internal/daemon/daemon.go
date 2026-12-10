package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/broker"
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/discovery"
	"github.com/ADPer0705/outpost/internal/dlp"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/ingress"
	"github.com/ADPer0705/outpost/internal/inspector"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/ratelimit"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/sanitizer"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/session"
	"github.com/ADPer0705/outpost/internal/supervisor"
	"github.com/ADPer0705/outpost/internal/taint"
	"github.com/ADPer0705/outpost/internal/tofu"
	"github.com/ADPer0705/outpost/internal/transport"
)

// Daemon is the running Outpost security proxy instance owning configuration,
// secrets vault integration, audit logging, security pipeline stages, upstream
// supervision, MCP HTTP ingress, and the Unix control plane.
//
// Constructed via [New], executed until signal or error via [Daemon.Run], and
// queried concurrently through [control.Controller].
type Daemon struct {
	version    string
	configPath string
	socketPath string
	listenAddr string
	startTime  time.Time
	jsonOutput bool

	mu          sync.RWMutex
	reloadMu    sync.Mutex
	cfg         *config.Config
	supervisor  *supervisor.Supervisor
	ctrlServer  *control.Server
	mcpServer   *http.Server
	auditLog    *audit.Logger
	tofuStore   *tofu.Store
	dlpRedactor *dlp.Redactor
	taintStore  *taint.Store
	sessionMgr  *session.Manager
	hitlGate    *hitl.Gate
	detectorSvc *detector.Service
	brokerMgr   *broker.Manager
	sandboxMgr  *sandbox.Manager
	discGuard   *discovery.Guard
}

// SetJSONOutput configures whether [Daemon.Run] emits lifecycle status
// messages as newline-delimited JSON instead of plain-text banners on stdout.
func (d *Daemon) SetJSONOutput(enabled bool) {
	if d != nil {
		d.jsonOutput = enabled
	}
}

func (d *Daemon) emitLifecycle(event string, fields map[string]any, plain string) {
	if d != nil && d.jsonOutput {
		payload := make(map[string]any, len(fields)+1)
		for k, v := range fields {
			payload[k] = v
		}
		payload["event"] = event
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(payload)
		return
	}
	fmt.Println(plain)
}

// Compile-time check that *Daemon satisfies control.Controller.
var _ control.Controller = (*Daemon)(nil)

func checkStrictAuditBoot(cfg *config.Config) error {
	if cfg == nil || !cfg.Security.StrictAuditBoot {
		return nil
	}
	findings := preflight.CheckConfig(cfg)
	if !preflight.HasCritical(findings) {
		return nil
	}
	var msgs []string
	for _, f := range findings {
		if f.Severity == preflight.SeverityCritical {
			msgs = append(msgs, fmt.Sprintf("%s (%s): %s", f.Code, f.Target, f.Message))
		}
	}
	return fmt.Errorf("strict_audit_boot rejected insecure config:\n  - %s", strings.Join(msgs, "\n  - "))
}

// New initializes all Outpost subsystems from configPath and prepares (without
// yet starting network listeners or eager upstreams) a runnable [Daemon].
//
// Enforces `security.strict_audit_boot` via [preflight.CheckConfig] when set,
// opens the secrets vault, derives HKDF keys for TOFU/HITL as needed, starts any
// configured [detector.Service], and wires the onion [interceptor.Pipeline],
// [multiplexer.Multiplexer], [ingress.HTTPHandler], and [control.Server].
// If socketPath is empty, `cfg.Server.AdminSocket` is used, falling back to
// [config.DefaultSocketPath] when both are empty. If factory is nil,
// [transport.Build] is used with [sandbox.Manager] and [broker.Manager] hooks
// attached automatically.
func New(version, configPath, socketPath string, factory transport.TransportFactory) (*Daemon, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if err := checkStrictAuditBoot(cfg); err != nil {
		return nil, err
	}

	vault, err := secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
	if err != nil {
		return nil, err
	}

	var auditSigner *audit.Signer
	if config.BoolVal(cfg.Security.AuditSign.Enabled, true) {
		masterDir := ""
		if strings.TrimSpace(cfg.Secrets.MasterKeyPath) != "" {
			masterDir = filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath))
		}
		privPath := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
		if privPath == "" && masterDir != "" {
			privPath = filepath.Join(masterDir, "audit.key")
		}
		pubPath := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
		if pubPath == "" && masterDir != "" {
			pubPath = filepath.Join(masterDir, "audit.pub")
		}
		auditSigner, err = audit.LoadOrCreateSigner(privPath, pubPath)
		if err != nil {
			return nil, fmt.Errorf("load audit signer: %w", err)
		}
	}

	auditLog, err := audit.NewSignedLogger(
		config.ExpandPath(cfg.Observability.AuditLog),
		cfg.Observability.OtelEndpoint,
		auditSigner,
	)
	if err != nil {
		return nil, err
	}

	var tofuStore *tofu.Store
	if config.BoolVal(cfg.Security.TOFU.Enabled, true) {
		hmacKey, err := vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)
		if err != nil {
			_ = auditLog.Close()
			return nil, fmt.Errorf("derive tofu hmac key: %w", err)
		}
		storePath := config.ExpandPath(cfg.Security.TOFU.StorePath)
		if storePath == "" && cfg.Observability.AuditLog != "" {
			storePath = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Observability.AuditLog)), "tofu.json")
		}
		tofuStore, err = tofu.OpenStore(storePath, hmacKey, cfg.Security.TOFU.PinNewAsQuarantined)
		if err != nil {
			_ = auditLog.Close()
			return nil, fmt.Errorf("open tofu store: %w", err)
		}
	}

	detSvc, err := detector.NewService(cfg.Security.Detector)
	if err != nil {
		_ = auditLog.Close()
		return nil, fmt.Errorf("init detector service: %w", err)
	}

	socketPath = config.ExpandPath(strings.TrimSpace(socketPath))
	if socketPath == "" {
		socketPath = config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket))
	}
	if socketPath == "" {
		socketPath = config.DefaultSocketPath()
	}
	if strings.TrimSpace(cfg.Server.Listen) == "" {
		cfg.Server.Listen = config.DefaultListenAddr
	} else {
		cfg.Server.Listen = strings.TrimSpace(cfg.Server.Listen)
	}

	brokerMgr := broker.NewManager(vault)
	sandboxMgr := sandbox.NewManager(auditLog)

	d := &Daemon{
		version:     version,
		configPath:  configPath,
		socketPath:  socketPath,
		listenAddr:  cfg.Server.Listen,
		startTime:   time.Now().UTC(),
		cfg:         cfg,
		auditLog:    auditLog,
		tofuStore:   tofuStore,
		detectorSvc: detSvc,
		brokerMgr:   brokerMgr,
		sandboxMgr:  sandboxMgr,
	}
	if factory == nil {
		factory = func(name string, resolvedEnv, resolvedHeaders map[string]string) (transport.UpstreamTransport, error) {
			d.mu.RLock()
			uCfg, ok := d.cfg.Upstreams[name]
			d.mu.RUnlock()
			if !ok {
				return nil, fmt.Errorf("unknown upstream %q", name)
			}
			tr, err := transport.Build(name, uCfg, resolvedEnv, resolvedHeaders)
			if err != nil {
				return nil, err
			}
			if st, ok := tr.(*transport.StdioTransport); ok && uCfg.Sandbox.Enabled {
				st.SetSandboxHook(sandboxMgr)
			}
			if ht, ok := tr.(*transport.StreamableHTTPTransport); ok {
				if prov := brokerMgr.HeaderProvider(name, uCfg); prov != nil {
					ht.SetHeaderProvider(prov)
				}
			}
			return tr, nil
		}
	}
	sup := supervisor.New(cfg, vault, factory)
	d.supervisor = sup
	d.ctrlServer = control.NewServer(socketPath, d)

	getCfg := func() *config.Config {
		d.mu.RLock()
		defer d.mu.RUnlock()
		return d.cfg
	}

	dlpRedactor, err := dlp.NewRedactor(getCfg, vault)
	if err != nil {
		sup.StopAll()
		_ = detSvc.Close()
		_ = auditLog.Close()
		return nil, fmt.Errorf("init dlp redactor: %w", err)
	}
	taintStore := taint.NewStore(getCfg)
	taintStore.SetEmbedder(detSvc)
	sessionMgr := session.NewManager(getCfg, detSvc, func(sKey string) {
		taintStore.ResetSession(sKey)
	})
	taintStore.SetProtectedCheck(sessionMgr.IsProtected)
	hitlGate := hitl.NewGate(getCfg, vault, auditLog, dlpRedactor.RedactText)

	d.dlpRedactor = dlpRedactor
	d.taintStore = taintStore
	d.sessionMgr = sessionMgr
	d.hitlGate = hitlGate

	// Onion pipeline:
	//   Request  (forward): rateLimit -> policy -> argInspector -> taint -> sessionFSM
	//   Response (reverse): sanitizer -> dlpRedactor -> sessionFSM -> taint -> rateLimit
	pipeline := interceptor.NewPipeline(
		ratelimit.NewLimiter(getCfg),
		interceptor.NewPolicyInterceptor(getCfg),
		inspector.NewArgInspector(getCfg),
		taintStore,
		sessionMgr,
		dlpRedactor,
		sanitizer.NewInterceptor(),
	)
	muxEngine := multiplexer.New(version, sup, pipeline, getCfg, auditLog)
	discGuard := discovery.NewGuard(compiler.NewRegistry(), tofuStore)
	d.discGuard = discGuard
	muxEngine.SetSecurityHooks(discGuard, hitlGate)
	muxEngine.SetReasonScrubber(dlpRedactor.RedactText)

	httpHandler := ingress.NewHTTPHandler(getCfg, muxEngine)
	httpHandler.SetQuarantineCheck(sessionMgr.HasQuarantinedClient)

	mux := http.NewServeMux()
	httpHandler.Register(mux)

	d.mcpServer = &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	return d, nil
}

// Run starts the Unix control plane, launches eager upstream servers, and
// serves MCP Streamable HTTP traffic until ctx cancels, `SIGINT`/`SIGTERM` is
// received, or the HTTP listener fails fatally, while handling `SIGHUP`
// configuration reloads.
//
// Both normal cancellation and HTTP listener startup/runtime errors run full
// resource cleanup: draining the HTTP server, stopping supervised upstreams,
// closing [detector.Service], shutting down the Unix control server, and
// closing [audit.Logger].
func (d *Daemon) Run(ctx context.Context) error {
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runCtx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()

	if d.mcpServer != nil {
		d.mcpServer.BaseContext = func(net.Listener) context.Context {
			return runCtx
		}
	}

	// Listen for SIGHUP to hot-reload outpost.yaml
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)

	sighupDone := make(chan struct{})
	go func() {
		defer close(sighupDone)
		for {
			select {
			case <-runCtx.Done():
				return
			case <-sighup:
				if err := d.Reload(); err != nil {
					fmt.Fprintf(os.Stderr, "SIGHUP reload failed: %v\n", err)
				} else {
					d.emitLifecycle("reloaded", map[string]any{"config_path": d.configPath}, fmt.Sprintf("Reloaded configuration from %s", d.configPath))
				}
			}
		}
	}()

	closeResources := func(shutdownCtx context.Context) error {
		cancelRun()
		<-sighupDone
		_ = d.mcpServer.Shutdown(shutdownCtx)
		d.supervisor.StopAll()
		if d.detectorSvc != nil {
			_ = d.detectorSvc.Close()
		}
		ctrlErr := d.ctrlServer.Shutdown(shutdownCtx)
		d.auditLog.Close()
		return ctrlErr
	}

	if err := d.ctrlServer.Start(); err != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = closeResources(shutdownCtx)
		return err
	}

	d.supervisor.StartEager(runCtx)

	errCh := make(chan error, 1)
	go func() {
		d.emitLifecycle("listening", map[string]any{
			"version":     d.version,
			"listen_addr": d.mcpServer.Addr,
			"socket_path": d.socketPath,
		}, fmt.Sprintf("Outpost %s listening on http://%s (control: %s)", d.version, d.mcpServer.Addr, d.socketPath))
		if err := d.mcpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-sigCtx.Done():
		d.emitLifecycle("shutting_down", nil, "\nShutting down Outpost...")
	case runErr = <-errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ctrlErr := closeResources(shutdownCtx)
	if runErr != nil {
		return runErr
	}
	return ctrlErr
}

// Status implements [control.Controller] by returning daemon version, PID,
// uptime, listen/socket addresses, and live upstream status snapshots.
func (d *Daemon) Status() control.DaemonStatus {
	d.mu.RLock()
	listen := d.cfg.Server.Listen
	d.mu.RUnlock()

	return control.DaemonStatus{
		Version:    d.version,
		PID:        os.Getpid(),
		UptimeSec:  int64(time.Since(d.startTime).Seconds()),
		ListenAddr: listen,
		SocketPath: d.socketPath,
		Upstreams:  d.supervisor.Snapshot(),
	}
}

// Upstreams implements [control.Controller] by returning status snapshots for
// all configured upstream MCP servers.
func (d *Daemon) Upstreams() []control.UpstreamStatus {
	return d.supervisor.Snapshot()
}

// SubscribeAudit implements [control.Controller] by returning up to lines
// recent buffered audit events, a live stream channel, and an idempotent
// unsubscribe function.
func (d *Daemon) SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func()) {
	return d.auditLog.Subscribe(lines)
}

func (d *Daemon) recordAdminAudit(method, upstream, tool string, err error) {
	if d == nil || d.auditLog == nil {
		return
	}
	verdict := "ALLOW"
	reason := ""
	if err != nil {
		verdict = "ERROR"
		reason = err.Error()
		if d.dlpRedactor != nil {
			reason = d.dlpRedactor.RedactText(reason)
		}
	}
	d.auditLog.Record(audit.Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "admin",
		ClientID:  "operator",
		Method:    method,
		Upstream:  upstream,
		Tool:      tool,
		Verdict:   verdict,
		Reason:    reason,
	})
}

// StartUpstream implements [control.Controller] by starting the named upstream
// server.
func (d *Daemon) StartUpstream(ctx context.Context, name string) error {
	err := d.supervisor.StartUpstream(ctx, name)
	d.recordAdminAudit("control/upstream/start", name, "", err)
	return err
}

// StopUpstream implements [control.Controller] by stopping the named upstream
// server.
func (d *Daemon) StopUpstream(name string) error {
	err := d.supervisor.StopUpstream(name)
	d.recordAdminAudit("control/upstream/stop", name, "", err)
	return err
}

// RestartUpstream implements [control.Controller] by stopping and restarting the
// named upstream server.
func (d *Daemon) RestartUpstream(ctx context.Context, name string) error {
	err := d.supervisor.RestartUpstream(ctx, name)
	d.recordAdminAudit("control/upstream/restart", name, "", err)
	return err
}

// ListTOFU implements [control.Controller] by returning all recorded TOFU tool
// pins, or nil when TOFU is disabled.
func (d *Daemon) ListTOFU() []control.TOFUPin {
	if d.tofuStore == nil {
		return nil
	}
	recs := d.tofuStore.List()
	out := make([]control.TOFUPin, 0, len(recs))
	for _, r := range recs {
		out = append(out, control.TOFUPin{
			Upstream:         r.Upstream,
			Tool:             r.Tool,
			Status:           r.Status,
			CanonicalHash:    r.CanonicalHash,
			Tier:             string(r.Tier),
			ExfilSink:        r.ExfilSink,
			LyingHint:        r.LyingHint,
			QuarantineReason: r.QuarantineReason,
		})
	}
	return out
}

// ApproveTOFU implements [control.Controller] by approving a quarantined TOFU
// pin identified by `<upstream>__<tool>`.
func (d *Daemon) ApproveTOFU(qualifiedTool string) error {
	if d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	err := d.tofuStore.Approve(qualifiedTool)
	up, tool, _ := strings.Cut(qualifiedTool, "__")
	d.recordAdminAudit("control/tofu/trust", up, tool, err)
	return err
}

// RevokeTOFU implements [control.Controller] by quarantining a TOFU pin
// identified by `<upstream>__<tool>`.
func (d *Daemon) RevokeTOFU(qualifiedTool string) error {
	if d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	err := d.tofuStore.Revoke(qualifiedTool)
	up, tool, _ := strings.Cut(qualifiedTool, "__")
	d.recordAdminAudit("control/tofu/revoke", up, tool, err)
	return err
}

// ResetTOFU implements [control.Controller] by clearing recorded TOFU pins for
// upstream (or all upstreams if upstream is empty).
func (d *Daemon) ResetTOFU(upstream string) error {
	if d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	err := d.tofuStore.Reset(upstream)
	d.recordAdminAudit("control/tofu/reset", upstream, "", err)
	return err
}

// ListApprovals implements [control.Controller] by returning currently
// suspended HITL approval requests.
func (d *Daemon) ListApprovals() []control.PendingApprovalView {
	if d.hitlGate == nil {
		return nil
	}
	return d.hitlGate.List()
}

// DecideApproval implements [control.Controller] by resolving a pending HITL
// request by ID, validating otp when destructive-action TOTP is required.
func (d *Daemon) DecideApproval(id string, approve bool, otp, reason string) error {
	if d.hitlGate == nil {
		return errors.New("HITL gate unavailable")
	}
	return d.hitlGate.Decide(id, approve, otp, reason)
}

// ListSessions implements [control.Controller] by returning snapshots of all
// active MCP client sessions and their risk/IFC state.
func (d *Daemon) ListSessions() []control.SessionView {
	if d.sessionMgr == nil {
		return nil
	}
	snaps := d.sessionMgr.List()
	out := make([]control.SessionView, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, control.SessionView{
			SessionKey:             s.SessionKey,
			ClientID:               s.ClientID,
			SessionID:              s.SessionID,
			RiskScore:              s.RiskScore,
			State:                  string(s.State),
			UntrustedInputIngested: s.UntrustedInputIngested,
			MaxSensitivityRead:     string(s.MaxSensitivityRead),
			PostUntrustedSinkCalls: s.PostUntrustedSinkCalls,
			LastActivity:           s.LastActivity,
		})
	}
	return out
}

// ResetSession implements [control.Controller] by clearing risk and paired taint
// state for the matching session ID or session key.
func (d *Daemon) ResetSession(id string) error {
	if d.sessionMgr == nil {
		return errors.New("session manager unavailable")
	}
	if !d.sessionMgr.Reset(id) {
		err := fmt.Errorf("session %q not found", id)
		d.recordAdminAudit("control/session/reset", "", id, err)
		return err
	}
	d.recordAdminAudit("control/session/reset", "", id, nil)
	return nil
}

// Reload implements [control.Controller] by reloading `outpost.yaml` (enforcing
// `security.strict_audit_boot` when enabled) and the secrets vault, applying
// updates atomically under a reload lock to [dlp.Redactor], [hitl.Gate],
// [broker.Manager], [discovery.Guard] (`InvalidateAll`), active policy/ingress
// config, and [supervisor.Supervisor], while preserving `server.listen` and
// `server.admin_socket` (emitting a stderr warning if changed) and recording an
// admin audit event.
func (d *Daemon) Reload() error {
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()

	cfg, err := config.Load(d.configPath)
	if err != nil {
		return err
	}
	if err := checkStrictAuditBoot(cfg); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Server.Listen) == "" && d.listenAddr != "" {
		cfg.Server.Listen = d.listenAddr
	} else if d.listenAddr != "" && strings.TrimSpace(cfg.Server.Listen) != d.listenAddr {
		fmt.Fprintf(os.Stderr, "reload warning: server.listen change (%q -> %q) requires daemon restart; keeping %q\n", d.listenAddr, cfg.Server.Listen, d.listenAddr)
		cfg.Server.Listen = d.listenAddr
	}
	if d.socketPath != "" && cfg.Server.AdminSocket != "" && config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket)) != d.socketPath {
		fmt.Fprintf(os.Stderr, "reload warning: server.admin_socket change requires daemon restart; keeping %q\n", d.socketPath)
		cfg.Server.AdminSocket = d.socketPath
	}
	vault, err := secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
	if err != nil {
		return err
	}

	if d.dlpRedactor != nil {
		if err := d.dlpRedactor.ReloadFromVault(vault); err != nil {
			return fmt.Errorf("reload dlp vault matcher: %w", err)
		}
	}
	if d.hitlGate != nil {
		d.hitlGate.SetVault(vault)
	}
	if d.brokerMgr != nil {
		d.brokerMgr.SetVault(vault)
	}
	if d.discGuard != nil {
		d.discGuard.InvalidateAll()
	}

	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()

	d.supervisor.Reload(cfg, vault)
	d.recordAdminAudit("control/reload", "", "", nil)
	return nil
}
