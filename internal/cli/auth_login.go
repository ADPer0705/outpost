package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/upstream"
)

// ============================================================================
// Login
// ============================================================================

// authLogin runs the authorization-code flow for one OAuth server. It never
// starts the proxy, security detector, or a listening MCP endpoint.
func (a *App) authLogin(args []string) error {
	fs := newFlagSet("auth login")
	var common commonFlags
	common.register(fs)
	noBrowser := fs.Bool("no-browser", false, "print the authorization URL instead of opening a browser")
	timeout := fs.Duration("timeout", 5*time.Minute, "maximum time to wait for the authorization callback")
	name, err := parseOne(fs, args, "server name", "outpost auth login [--no-browser] [--timeout DURATION] <server>")
	if err != nil {
		return err
	}
	if *timeout <= 0 {
		return usageErrorf("auth login: --timeout must be greater than zero")
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return upstream.LoginOAuth(ctx, cfg, resolved, name, upstream.OAuthLoginOptions{
		Output:      a.out,
		OpenBrowser: !*noBrowser,
		Timeout:     *timeout,
	})
}
