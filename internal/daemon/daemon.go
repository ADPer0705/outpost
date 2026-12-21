package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/admin"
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
	"github.com/ADPer0705/outpost/internal/ui"
	"github.com/ADPer0705/outpost/web"
)

// === Types ===================================================================

// Daemon is the running Outpost security proxy instance owning configuration,
// secrets vault integration, audit logging, security pipeline stages, upstream
// supervision, MCP HTTP ingress, and the Unix control plane.
//
// Constructed via [New], executed until signal or error via [Daemon.Run], torn
// down idempotently via [Daemon.Close], and queried concurrently through
// [control.Controller].
type Daemon struct {
	version          string
	configPath       string
	socketPath       string
	configuredListen string
	listenAddr       string
	uiConfigured     string
	uiListenAddr     string
	uiEnabled        bool
	startTime        time.Time
	started          atomic.Bool
	jsonOutput       atomic.Bool

	outMu  sync.Mutex
	out    io.Writer
	errOut io.Writer

	closeOnce sync.Once
	closeErr  error

	mu          sync.RWMutex
	reloadMu    sync.Mutex
	cfg         *config.Config
	supervisor  *supervisor.Supervisor
	ctrlServer  *control.Server
	mcpServer   *http.Server
	uiServer    *ui.Server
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

// === Construction ============================================================

// New initializes all Outpost subsystems from configPath and prepares (without
// yet starting network listeners or eager upstreams) a runnable [Daemon].
//
// Enforces `security.strict_audit_boot` via [preflight.CheckConfig] when set,
// opens the secrets vault, derives HKDF keys for TOFU/HITL as needed, starts
// any configured [detector.Service], and wires the onion
// [interceptor.Pipeline], [multiplexer.Multiplexer], [ingress.HTTPHandler], and
// [control.Server]. If socketPath is empty, `cfg.Server.AdminSocket` is used,
// falling back to [config.DefaultSocketPath] when both are empty. If factory
// is nil, [transport.Build] is used with [sandbox.Manager] and [broker.Manager]
// hooks attached automatically.
func New(
	version, configPath, socketPath string,
	factory transport.TransportFactory,
) (*Daemon, error) {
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

	var (
		auditLog  *audit.Logger
		detSvc    *detector.Service
		sup       *supervisor.Supervisor
		committed bool
	)
	defer func() {
		if committed {
			return
		}
		if sup != nil {
			sup.StopAll()
		}
		if detSvc != nil {
			_ = detSvc.Close()
		}
		if auditLog != nil {
			_ = auditLog.Close()
		}
	}()

	auditLog, err = openAuditLogger(cfg)
	if err != nil {
		return nil, err
	}

	tofuStore, err := openTOFUStore(cfg, vault)
	if err != nil {
		return nil, err
	}

	detSvc, err = detector.NewService(cfg.Security.Detector)
	if err != nil {
		return nil, fmt.Errorf("init detector service: %w", err)
	}

	resolvedSocket := resolveSocketPath(socketPath, cfg)
	if strings.TrimSpace(cfg.Server.Listen) == "" {
		cfg.Server.Listen = config.DefaultListenAddr
	} else {
		cfg.Server.Listen = strings.TrimSpace(cfg.Server.Listen)
	}

	brokerMgr := broker.NewManager(vault)
	sandboxMgr := sandbox.NewManager(auditLog)

	uiConfigured := strings.TrimSpace(cfg.Server.UIListen)

	d := &Daemon{
		version:          version,
		configPath:       configPath,
		socketPath:       resolvedSocket,
		configuredListen: cfg.Server.Listen,
		listenAddr:       cfg.Server.Listen,
		uiConfigured:     uiConfigured,
		uiListenAddr:     uiConfigured,
		uiEnabled:        uiConfigured != "",
		startTime:        time.Now().UTC(),
		out:              os.Stdout,
		errOut:           os.Stderr,
		cfg:              cfg,
		auditLog:         auditLog,
		tofuStore:        tofuStore,
		detectorSvc:      detSvc,
		brokerMgr:        brokerMgr,
		sandboxMgr:       sandboxMgr,
	}
	if factory == nil {
		factory = defaultTransportFactory(d, brokerMgr, sandboxMgr)
	}
	sup = supervisor.New(cfg, vault, factory)
	d.supervisor = sup
	d.ctrlServer = control.NewServer(resolvedSocket, d)

	getCfg := func() *config.Config {
		d.mu.RLock()
		defer d.mu.RUnlock()
		return d.cfg
	}

	dlpRedactor, err := dlp.NewRedactor(getCfg, vault)
	if err != nil {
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
	//   Request  (forward): rateLimit -> policy -> argInspector -> taint ->
	//                       sessionFSM -> dlpRedactor -> sanitizer
	//   Response (reverse): sanitizer -> dlpRedactor -> sessionFSM -> taint ->
	//                       rateLimit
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
	if detSvc != nil && detSvc.Healthy() {
		discGuard.SetInjectionScorer(detSvc, 0.70)
	}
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

	committed = true
	return d, nil
}

// === Lifecycle ===============================================================

// SetJSONOutput configures whether [Daemon.Run] emits lifecycle status
// messages as newline-delimited JSON instead of plain-text banners.
func (d *Daemon) SetJSONOutput(enabled bool) {
	if d != nil {
		d.jsonOutput.Store(enabled)
	}
}

// SetOutput overrides the stdout and stderr writers used by lifecycle banners
// and reload/signal diagnostics. Non-nil writers replace the existing targets.
func (d *Daemon) SetOutput(stdout, stderr io.Writer) {
	if d == nil {
		return
	}
	d.outMu.Lock()
	defer d.outMu.Unlock()
	if stdout != nil {
		d.out = stdout
	}
	if stderr != nil {
		d.errOut = stderr
	}
}

// EnableUI enables the embedded loopback Web UI server on listenAddr (falling
// back to cfg.Server.UIListen, then "127.0.0.1:0" when empty) before Run is
// called.
func (d *Daemon) EnableUI(listenAddr string) error {
	if d == nil {
		return errors.New("daemon unavailable")
	}
	if d.started.Load() {
		return errors.New("cannot enable UI after daemon started")
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	target := strings.TrimSpace(listenAddr)
	if target == "" && d.cfg != nil {
		target = strings.TrimSpace(d.cfg.Server.UIListen)
	}
	if target == "" {
		target = "127.0.0.1:0"
	}
	if err := ui.ValidateLoopbackAddr(target); err != nil {
		return err
	}
	d.uiEnabled = true
	d.uiListenAddr = target
	return nil
}

// Run starts the Unix control plane, binds the MCP HTTP listener, launches
// eager upstream servers, and serves traffic until ctx cancels,
// `SIGINT`/`SIGTERM` is received, or the HTTP server fails fatally, while
// handling `SIGHUP` configuration reloads.
//
// Both normal cancellation and startup/runtime errors run full resource
// cleanup: draining or force-closing the HTTP server, shutting down the Unix
// control server, stopping supervised upstreams, closing [detector.Service],
// and closing [audit.Logger].
func (d *Daemon) Run(ctx context.Context) error {
	if d == nil {
		return errors.New("daemon unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !d.started.CompareAndSwap(false, true) {
		return errors.New("daemon already started")
	}
	if ctx.Err() != nil {
		return d.Close()
	}

	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runCtx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()

	if d.mcpServer != nil {
		d.mcpServer.BaseContext = func(net.Listener) context.Context {
			return runCtx
		}
	}

	// Listen for SIGHUP to hot-reload outpost.yaml.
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
					d.emitStderr("SIGHUP reload failed: %v\n", err)
				} else {
					d.emitLifecycle(
						"reloaded",
						map[string]any{"config_path": d.configPath},
						fmt.Sprintf("Reloaded configuration from %s", d.configPath),
					)
				}
			}
		}
	}()

	var serveDone chan struct{}
	closeResources := func(shutdownCtx context.Context) error {
		cancelRun()
		<-sighupDone
		if d.mcpServer != nil {
			if err := d.mcpServer.Shutdown(shutdownCtx); err != nil {
				_ = d.mcpServer.Close()
			}
		}
		if serveDone != nil {
			<-serveDone
		}
		var ctrlErr, uiErr error
		d.mu.RLock()
		activeUI := d.uiServer
		d.mu.RUnlock()
		if activeUI != nil {
			uiErr = activeUI.Shutdown(shutdownCtx)
		}
		if d.ctrlServer != nil {
			ctrlErr = d.ctrlServer.Shutdown(shutdownCtx)
		}
		closeErr := d.Close()
		return errors.Join(ctrlErr, uiErr, closeErr)
	}

	if d.ctrlServer != nil {
		if err := d.ctrlServer.Start(); err != nil {
			shutdownCtx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()
			_ = closeResources(shutdownCtx)
			return err
		}
	}

	listenTarget := d.currentListenAddr()
	if d.mcpServer != nil && d.mcpServer.Addr != "" {
		listenTarget = d.mcpServer.Addr
	}
	ln, err := net.Listen("tcp", listenTarget)
	if err != nil {
		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()
		_ = closeResources(shutdownCtx)
		return err
	}

	boundAddr := ln.Addr().String()
	d.mu.Lock()
	d.listenAddr = boundAddr
	if d.cfg != nil {
		d.cfg.Server.Listen = boundAddr
	}
	uiEnabled := d.uiEnabled
	uiListen := d.uiListenAddr
	d.mu.Unlock()

	var (
		uiSrv   *ui.Server
		uiBound string
		uiURL   string
	)
	if uiEnabled {
		if strings.TrimSpace(uiListen) == "" {
			uiListen = "127.0.0.1:0"
		}
		adminSvc := admin.NewService(
			d.configPath,
			d.socketPath,
			d.socketPath != "",
			d.version,
		)
		var uiErr error
		uiSrv, uiErr = ui.NewServer(adminSvc, uiListen, web.DistFS)
		if uiErr != nil {
			_ = ln.Close()
			shutdownCtx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()
			_ = closeResources(shutdownCtx)
			return uiErr
		}
		uiBound, uiErr = uiSrv.Start()
		if uiErr != nil {
			_ = ln.Close()
			shutdownCtx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()
			_ = closeResources(shutdownCtx)
			return uiErr
		}
		uiURL, uiErr = uiSrv.MintBootstrapURL()
		if uiErr != nil {
			_ = ln.Close()
			shutdownCtx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()
			_ = uiSrv.Shutdown(shutdownCtx)
			_ = closeResources(shutdownCtx)
			return uiErr
		}
		d.mu.Lock()
		d.uiServer = uiSrv
		d.mu.Unlock()
	}

	if d.supervisor != nil {
		d.supervisor.StartEager(runCtx)
	}

	d.emitLifecycle("listening", map[string]any{
		"version":     d.version,
		"listen_addr": boundAddr,
		"socket_path": d.socketPath,
	}, fmt.Sprintf(
		"Outpost %s listening on http://%s (control: %s)",
		d.version,
		boundAddr,
		d.socketPath,
	))
	if uiSrv != nil {
		d.emitLifecycle("ui_listening", map[string]any{
			"listen_addr": uiBound,
			"url":         uiURL,
		}, fmt.Sprintf("Outpost UI listening at %s", uiURL))
	}

	errCh := make(chan error, 1)
	if d.mcpServer != nil {
		serveDone = make(chan struct{})
		go func() {
			defer close(serveDone)
			err := d.mcpServer.Serve(ln)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	} else {
		_ = ln.Close()
	}

	var runErr error
	select {
	case <-sigCtx.Done():
		d.emitLifecycle("shutting_down", nil, "\nShutting down Outpost...")
	case runErr = <-errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cleanupErr := closeResources(shutdownCtx)
	if runErr != nil {
		return runErr
	}
	return cleanupErr
}

// Close idempotently stops supervised upstreams and closes [detector.Service]
// and [audit.Logger]. Calling Close on a nil Daemon or multiple times is safe.
func (d *Daemon) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		if d.supervisor != nil {
			d.supervisor.StopAll()
		}
		var detErr, auditErr error
		if d.detectorSvc != nil {
			detErr = d.detectorSvc.Close()
		}
		if d.auditLog != nil {
			auditErr = d.auditLog.Close()
		}
		d.closeErr = errors.Join(detErr, auditErr)
	})
	return d.closeErr
}

// === Helpers =================================================================

// emitLifecycle writes a daemon lifecycle notification either as a JSON object
// line (when JSON output mode is enabled) or as a plain-text banner line.
func (d *Daemon) emitLifecycle(event string, fields map[string]any, plain string) {
	w := io.Writer(os.Stdout)
	if d != nil {
		d.outMu.Lock()
		defer d.outMu.Unlock()
		if d.out != nil {
			w = d.out
		}
	}

	if d != nil && d.jsonOutput.Load() {
		payload := make(map[string]any, len(fields)+1)
		for k, v := range fields {
			payload[k] = v
		}
		payload["event"] = event
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(payload)
		return
	}
	_, _ = fmt.Fprintln(w, plain)
}

// emitStderr writes a formatted warning or error line under d.outMu to d.errOut
// (defaulting to os.Stderr).
func (d *Daemon) emitStderr(format string, args ...any) {
	w := io.Writer(os.Stderr)
	if d != nil {
		d.outMu.Lock()
		defer d.outMu.Unlock()
		if d.errOut != nil {
			w = d.errOut
		}
	}
	_, _ = fmt.Fprintf(w, format, args...)
}

// currentListenAddr returns the active listen address under d.mu.RLock.
func (d *Daemon) currentListenAddr() string {
	if d == nil {
		return ""
	}
	d.mu.RLock()
	addr := d.listenAddr
	if addr == "" && d.cfg != nil {
		addr = d.cfg.Server.Listen
	}
	d.mu.RUnlock()
	return addr
}

// preserveUIListenOnReload emits a warning if server.ui_listen changed from
// the startup value and restores the startup ui_listen in cfg so the active UI
// listener remains unchanged across reloads.
func (d *Daemon) preserveUIListenOnReload(cfg *config.Config) {
	if d == nil || cfg == nil {
		return
	}
	d.mu.RLock()
	startupUI := d.uiConfigured
	uiSrv := d.uiServer
	uiListen := d.uiListenAddr
	d.mu.RUnlock()

	newUI := strings.TrimSpace(cfg.Server.UIListen)
	if newUI == startupUI {
		return
	}
	keeping := startupUI
	if uiSrv != nil {
		if bound := uiSrv.BoundAddr(); bound != "" {
			keeping = bound
		}
	} else if keeping == "" && uiListen != "" {
		keeping = uiListen
	}
	d.emitStderr(
		"reload warning: server.ui_listen change (%q -> %q) requires "+
			"daemon restart; keeping %q\n",
		startupUI,
		newUI,
		keeping,
	)
	cfg.Server.UIListen = startupUI
}

// checkStrictAuditBoot rejects configs with unaccepted CRITICAL preflight
// findings when security.strict_audit_boot is enabled.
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
		if f.Severity == preflight.SeverityCritical && !f.Accepted {
			msgs = append(
				msgs,
				fmt.Sprintf("%s (%s): %s", f.Code, f.Target, f.Message),
			)
		}
	}
	return fmt.Errorf(
		"strict_audit_boot rejected insecure config:\n  - %s",
		strings.Join(msgs, "\n  - "),
	)
}

// openAuditLogger initializes the optional Ed25519 signer and opens the
// signed JSONL audit logger for cfg.
func openAuditLogger(cfg *config.Config) (*audit.Logger, error) {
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
		var err error
		auditSigner, err = audit.LoadOrCreateSigner(privPath, pubPath)
		if err != nil {
			return nil, fmt.Errorf("load audit signer: %w", err)
		}
	}
	return audit.NewSignedLogger(
		config.ExpandPath(cfg.Observability.AuditLog),
		auditSigner,
	)
}

// openTOFUStore opens the HMAC-signed TOFU pin store when TOFU is enabled.
func openTOFUStore(cfg *config.Config, vault *secrets.Vault) (*tofu.Store, error) {
	if !config.BoolVal(cfg.Security.TOFU.Enabled, true) {
		return nil, nil
	}
	hmacKey, err := vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)
	if err != nil {
		return nil, fmt.Errorf("derive tofu hmac key: %w", err)
	}
	storePath := config.ExpandPath(cfg.Security.TOFU.StorePath)
	if storePath == "" && cfg.Observability.AuditLog != "" {
		auditDir := filepath.Dir(config.ExpandPath(cfg.Observability.AuditLog))
		storePath = filepath.Join(auditDir, "tofu.json")
	}
	store, err := tofu.OpenStore(
		storePath,
		hmacKey,
		cfg.Security.TOFU.PinNewAsQuarantined,
	)
	if err != nil {
		return nil, fmt.Errorf("open tofu store: %w", err)
	}
	return store, nil
}

// resolveSocketPath picks the effective admin Unix socket path from the CLI
// override, configured server.admin_socket, or config.DefaultSocketPath.
func resolveSocketPath(socketPath string, cfg *config.Config) string {
	resolved := config.ExpandPath(strings.TrimSpace(socketPath))
	if resolved == "" {
		resolved = config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket))
	}
	if resolved == "" {
		resolved = config.DefaultSocketPath()
	}
	return resolved
}

// defaultTransportFactory constructs upstream transports with sandbox and OAuth
// broker hooks wired from live daemon configuration.
func defaultTransportFactory(
	d *Daemon,
	brokerMgr *broker.Manager,
	sandboxMgr *sandbox.Manager,
) transport.TransportFactory {
	return func(
		name string,
		resolvedEnv, resolvedHeaders map[string]string,
	) (transport.UpstreamTransport, error) {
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
