// ============================================================================
// File: serve.go
// Purpose: Run the Outpost proxy in the foreground.
// ============================================================================

package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ADPer0705/outpost/internal/server"
)

// serve loads the config, applies command-line overrides, and runs the proxy
// until the process receives SIGINT or SIGTERM.
func (a *App) serve(args []string) error {
	fs := newFlagSet("serve")
	var common commonFlags
	common.register(fs)
	httpAddr := fs.String("http", "", "override the listen address (host:port)")
	stdio := fs.Bool("stdio", false, "serve MCP over stdin/stdout instead of HTTP")
	if err := parseFlags(fs, args, "outpost serve [--config FILE] [--http ADDR] [--stdio]"); err != nil {
		return err
	}

	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	if *httpAddr != "" {
		cfg.Listen.HTTP = *httpAddr
	}
	if *stdio {
		cfg.Listen.Stdio = true
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	srv, err := server.New(cfg, resolved)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Run(ctx)
}
