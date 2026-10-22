// ============================================================================
// File: auth.go
// Purpose: Implement the "outpost auth" OAuth command group.
// ============================================================================

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/oauth"
	"github.com/ADPer0705/outpost/internal/upstream"
)

// ============================================================================
// Section: Command group
// ============================================================================

// authCommands is the subcommand registry for "outpost auth".
var authCommands = []subcommand{
	{
		name:    "login",
		summary: "authorize an OAuth upstream server",
		usage:   "outpost auth login [--no-browser] [--timeout DURATION] <server>",
		run:     (*App).authLogin,
	},
	{
		name:    "status",
		summary: "show OAuth token status without printing tokens",
		usage:   "outpost auth status [--config FILE] [server]",
		run:     (*App).authStatus,
	},
	{
		name:    "logout",
		summary: "remove a stored OAuth token",
		usage:   "outpost auth logout <server>",
		run:     (*App).authLogout,
	},
}

// auth dispatches the "outpost auth" subcommands.
func (a *App) auth(args []string) error {
	return a.runSubcommands("auth", args, authCommands)
}

// ============================================================================
// Section: Subcommands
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

// authStatus prints safe token metadata for one or all OAuth servers.
func (a *App) authStatus(args []string) error {
	fs := newFlagSet("auth status")
	var common commonFlags
	common.register(fs)
	target, err := parseAtMostOne(fs, args, "outpost auth status [--config FILE] [server]")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	cfg = cfg.Expanded()
	if err := cfg.ValidateOAuthTokenPaths(resolved); err != nil {
		return err
	}
	var names []string
	if target != "" {
		s, ok := cfg.Servers[target]
		if !ok || s == nil {
			return fmt.Errorf("unknown server %q", target)
		}
		if s.Auth.Type != config.AuthTypeOAuth {
			return fmt.Errorf("server %q does not use OAuth auth", target)
		}
		names = []string{target}
	} else {
		for _, name := range cfg.ServerNames() {
			if cfg.Servers[name] != nil && cfg.Servers[name].Auth.Type == config.AuthTypeOAuth {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		fmt.Fprintln(a.out, "no OAuth servers configured")
		return nil
	}

	w := newTable(a.out)
	if _, err := fmt.Fprintln(w, "SERVER\tSTATUS\tCLIENT\tEXPIRES\tTOKEN FILE"); err != nil {
		return err
	}
	var notes []string
	for _, name := range names {
		s := cfg.Servers[name]
		path, err := config.OAuthTokenPath(resolved, s.Auth, name)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		store := oauth.NewStore(path, name, s.URL)
		status, err := store.LoadStatus()
		if err != nil {
			state := "not logged in"
			if !errors.Is(err, oauth.ErrNotLoggedIn) {
				state = "error"
				notes = append(notes, fmt.Sprintf("%s: %v", name, err))
			}
			if _, printErr := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", name, state, s.Auth.ClientID, "-", path); printErr != nil {
				return printErr
			}
			continue
		}
		state := "logged in"
		switch {
		case status.Resource != s.URL:
			state = "resource mismatch"
		case s.Auth.ClientID != "" && status.ClientID != s.Auth.ClientID:
			state = "client mismatch"
		case status.Expired && status.HasRefreshToken:
			state = "refreshable"
		case status.Expired:
			state = "expired"
		}
		expires := "never"
		if !status.ExpiresAt.IsZero() {
			expires = status.ExpiresAt.Format(time.RFC3339)
		}
		if _, printErr := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", name, state, status.ClientID, expires, status.Path); printErr != nil {
			return printErr
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, note := range notes {
		fmt.Fprintln(a.err, note)
	}
	return nil
}

// authLogout deletes one server's token file. It does not edit the config.
func (a *App) authLogout(args []string) error {
	fs := newFlagSet("auth logout")
	var common commonFlags
	common.register(fs)
	name, err := parseOne(fs, args, "server name", "outpost auth logout <server>")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	cfg = cfg.Expanded()
	s, ok := cfg.Servers[name]
	if !ok || s == nil {
		return fmt.Errorf("unknown server %q", name)
	}
	if s.Auth.Type != config.AuthTypeOAuth {
		return fmt.Errorf("server %q does not use OAuth auth", name)
	}
	path, err := config.OAuthTokenPath(resolved, s.Auth, name)
	if err != nil {
		return err
	}
	if err := oauth.NewStore(path, name, s.URL).Remove(); err != nil {
		if errors.Is(err, oauth.ErrNotLoggedIn) {
			fmt.Fprintf(a.out, "server %q is not logged in\n", name)
			return nil
		}
		return err
	}
	fmt.Fprintf(a.out, "logged out %q (removed %s)\n", name, path)
	return nil
}
