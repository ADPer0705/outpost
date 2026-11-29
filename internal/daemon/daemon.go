package daemon

import (
	"context"
	"errors"
	"fmt"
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
	startTime  time.Time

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
// If socketPath is empty, `cfg.Server.AdminSocket` is used. If factory is nil,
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
		privPath := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
		pubPath := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
		if privPath == "" && cfg.Observability.AuditLog != "" {
			privPath = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath)), "audit.key")
			pubPath = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath)), "audit.pub")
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

	if socketPath == "" {
		socketPath = config.ExpandPath(cfg.Server.AdminSocket)
	}

	brokerMgr := broker.NewManager(vault)
	sandboxMgr := sandbox.NewManager(auditLog)

	d := &Daemon{
		version:     version,
		configPath:  configPath,
		socketPath:  socketPath,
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
		_ = detSvc.Close()
		_ = auditLog.Close()
		return nil, fmt.Errorf("init dlp redactor: %w", err)
	}
	taintStore := taint.NewStore(getCfg)
	taintStore.SetEmbedder(detSvc)
	sessionMgr := session.NewManager(getCfg, detSvc, func(sKey string) {
		taintStore.ResetSession(sKey)
	})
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
	muxEngine.SetSecurityHooks(discGuard, hitlGate)
	muxEngine.SetReasonScrubber(dlpRedactor.RedactText)

	httpHandler := ingress.NewHTTPHandler(getCfg, muxEngine)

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
					fmt.Printf("Reloaded configuration from %s\n", d.configPath)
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
		fmt.Printf("Outpost %s listening on http://%s (control: %s)\n", d.version, d.mcpServer.Addr, d.socketPath)
		if err := d.mcpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-sigCtx.Done():
		fmt.Println("\nShutting down Outpost...")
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

// StartUpstream implements [control.Controller] by starting the named upstream
// server.
func (d *Daemon) StartUpstream(ctx context.Context, name string) error {
	return d.supervisor.StartUpstream(ctx, name)
}

// StopUpstream implements [control.Controller] by stopping the named upstream
// server.
func (d *Daemon) StopUpstream(name string) error {
	return d.supervisor.StopUpstream(name)
}

// RestartUpstream implements [control.Controller] by stopping and restarting the
// named upstream server.
func (d *Daemon) RestartUpstream(ctx context.Context, name string) error {
	return d.supervisor.RestartUpstream(ctx, name)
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
	return d.tofuStore.Approve(qualifiedTool)
}

// RevokeTOFU implements [control.Controller] by quarantining a TOFU pin
// identified by `<upstream>__<tool>`.
func (d *Daemon) RevokeTOFU(qualifiedTool string) error {
	if d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	return d.tofuStore.Revoke(qualifiedTool)
}

// ResetTOFU implements [control.Controller] by clearing recorded TOFU pins for
// upstream (or all upstreams if upstream is empty).
func (d *Daemon) ResetTOFU(upstream string) error {
	if d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	return d.tofuStore.Reset(upstream)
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
		return fmt.Errorf("session %q not found", id)
	}
	return nil
}

// Reload implements [control.Controller] by reloading `outpost.yaml` (enforcing
// `security.strict_audit_boot` when enabled) and the secrets vault, applying
// updates atomically under a reload lock to [dlp.Redactor], [hitl.Gate],
// [broker.Manager], active policy/ingress config, and [supervisor.Supervisor].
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

	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()

	d.supervisor.Reload(cfg, vault)
	return nil
}
