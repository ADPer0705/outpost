package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/ingress"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/ADPer0705/outpost/internal/multiplexer"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/supervisor"
	"github.com/ADPer0705/outpost/internal/transport"
)

type Daemon struct {
	version    string
	configPath string
	socketPath string
	startTime  time.Time

	mu         sync.RWMutex
	cfg        *config.Config
	supervisor *supervisor.Supervisor
	ctrlServer *control.Server
	mcpServer  *http.Server
	auditLog   *audit.Logger
}

func New(version, configPath, socketPath string, factory transport.TransportFactory) (*Daemon, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	vault, err := secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
	if err != nil {
		return nil, err
	}

	auditLog, err := audit.NewLogger(
		config.ExpandPath(cfg.Observability.AuditLog),
		cfg.Observability.OtelEndpoint,
	)
	if err != nil {
		return nil, err
	}

	if socketPath == "" {
		socketPath = config.ExpandPath(cfg.Server.AdminSocket)
	}

	d := &Daemon{
		version:    version,
		configPath: configPath,
		socketPath: socketPath,
		startTime:  time.Now().UTC(),
		cfg:        cfg,
		auditLog:   auditLog,
	}
	if factory == nil {
		factory = func(name string, resolvedEnv, resolvedHeaders map[string]string) (transport.UpstreamTransport, error) {
			d.mu.RLock()
			uCfg, ok := d.cfg.Upstreams[name]
			d.mu.RUnlock()
			if !ok {
				return nil, fmt.Errorf("unknown upstream %q", name)
			}
			return transport.Build(name, uCfg, resolvedEnv, resolvedHeaders)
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

	pipeline := interceptor.NewPipeline(
		interceptor.NewPolicyInterceptor(getCfg),
	)
	muxEngine := multiplexer.New(version, sup, pipeline, getCfg, auditLog)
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

func (d *Daemon) Run(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Listen for SIGHUP to hot-reload outpost.yaml
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)

	go func() {
		for {
			select {
			case <-ctx.Done():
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

	if err := d.ctrlServer.Start(); err != nil {
		return err
	}

	d.supervisor.StartEager(ctx)

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("Outpost %s listening on http://%s (control: %s)\n", d.version, d.mcpServer.Addr, d.socketPath)
		if err := d.mcpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		fmt.Println("\nShutting down Outpost...")
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	d.supervisor.StopAll()
	_ = d.mcpServer.Shutdown(shutdownCtx)
	d.auditLog.Close()
	return d.ctrlServer.Shutdown(shutdownCtx)
}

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

func (d *Daemon) Upstreams() []control.UpstreamStatus {
	return d.supervisor.Snapshot()
}

func (d *Daemon) SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func()) {
	return d.auditLog.Subscribe(lines)
}

func (d *Daemon) StartUpstream(ctx context.Context, name string) error {
	return d.supervisor.StartUpstream(ctx, name)
}

func (d *Daemon) StopUpstream(name string) error {
	return d.supervisor.StopUpstream(name)
}

func (d *Daemon) RestartUpstream(ctx context.Context, name string) error {
	return d.supervisor.RestartUpstream(ctx, name)
}

func (d *Daemon) Reload() error {
	cfg, err := config.Load(d.configPath)
	if err != nil {
		return err
	}
	vault, err := secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
	if err != nil {
		return err
	}

	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()

	d.supervisor.Reload(cfg, vault)
	return nil
}
