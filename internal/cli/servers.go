package cli

import (
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/ADPer0705/outpost/internal/sandbox"
)

// ============================================================================
// Command group
// ============================================================================

// serverCommands is the subcommand registry for "outpost server".
var serverCommands = []subcommand{
	{
		name:    "add",
		summary: "add an upstream server",
		usage:   "outpost server add [flags] <name>",
		run:     (*App).serverAdd,
	},
	{
		name:    "list",
		aliases: []string{"ls"},
		summary: "list upstream servers",
		usage:   "outpost server list [--config FILE]",
		run:     (*App).serverList,
	},
	{
		name:    "remove",
		aliases: []string{"rm"},
		summary: "remove an upstream server",
		usage:   "outpost server remove <name>",
		run:     (*App).serverRemove,
	},
	{
		name:    "enable",
		summary: "enable an upstream server",
		usage:   "outpost server enable <name>",
		run:     (*App).serverEnable,
	},
	{
		name:    "disable",
		summary: "disable an upstream server",
		usage:   "outpost server disable <name>",
		run:     (*App).serverDisable,
	},
}

// server dispatches the "outpost server" subcommands.
func (a *App) server(args []string) error {
	return a.runSubcommands("server", args, serverCommands)
}

// ============================================================================
// Subcommands
// ============================================================================

// serverList prints the configured upstream servers.
func (a *App) serverList(args []string) error {
	fs := newFlagSet("server list")
	var common commonFlags
	common.register(fs)
	if err := parseFlags(fs, args, "outpost server list [--config FILE]"); err != nil {
		return err
	}
	cfg, _, err := common.load(false)
	if err != nil {
		return err
	}
	w := newTable(a.out)
	fmt.Fprintln(w, "NAME\tENABLED\tTRANSPORT\tSANDBOX\tTARGET\tAUTH\tRESTART")
	for _, name := range cfg.ServerNames() {
		s := cfg.Servers[name]
		target := config.RedactURL(s.URL)
		sandboxValue := "-"
		if s.Transport == config.TransportStdio {
			target = s.Command
			if len(s.Args) > 0 {
				target += " " + fmt.Sprint(s.Args)
			}
			sandboxValue = sandboxSummary(cfg, s)
		}
		fmt.Fprintf(w, "%s\t%t\t%s\t%s\t%s\t%s\t%s\n", name, s.Enabled, s.Transport, sandboxValue, target, authSummary(s), s.Restart)
	}
	return w.Flush()
}

func sandboxSummary(cfg *config.Config, s *config.Server) string {
	effective := sandbox.Effective(cfg, s)
	if effective.Mode == config.SandboxModeOff {
		return "off"
	}
	if effective.Network == config.SandboxNetworkHost {
		return "enforce:host"
	}
	return "enforce"
}

// authSummary renders a non-secret auth description for "server list".
func authSummary(s *config.Server) string {
	switch s.Auth.Type {
	case config.AuthTypeBearer:
		if name, ok, err := credential.One(s.Auth.Token); err == nil && ok {
			return "bearer " + name
		}
		return "bearer"
	case config.AuthTypeOAuth:
		if s.Auth.ClientID != "" {
			return "oauth " + s.Auth.ClientID
		}
		return "oauth (dynamic client)"
	default:
		for key := range s.Headers {
			if strings.EqualFold(key, "Authorization") {
				return "header"
			}
		}
		return "none"
	}
}

// serverRemove removes the named upstream server from the config.
func (a *App) serverRemove(args []string) error {
	fs := newFlagSet("server remove")
	var common commonFlags
	common.register(fs)
	name, err := parseOne(fs, args, "server name", "outpost server remove <name>")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	if _, ok := cfg.Servers[name]; !ok {
		return fmt.Errorf("unknown server %q", name)
	}
	delete(cfg.Servers, name)
	removeServerFromAuthorization(cfg, name)
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "removed server %q\n", name)
	return nil
}

// removeServerFromAuthorization drops rules that reference a removed upstream,
// so the saved document remains valid under strict authorization validation.
// Wildcards and built-in rules are preserved.
func removeServerFromAuthorization(cfg *config.Config, name string) {
	filter := func(rules []config.AuthorizationRule) []config.AuthorizationRule {
		kept := make([]config.AuthorizationRule, 0, len(rules))
		for _, rule := range rules {
			if rule.Server != name {
				kept = append(kept, rule)
			}
		}
		if len(kept) == 0 {
			return nil
		}
		return kept
	}
	for _, role := range cfg.Authorization.Roles {
		if role == nil {
			continue
		}
		role.Allow = filter(role.Allow)
		role.Deny = filter(role.Deny)
	}
	filterPrincipal := func(p *config.AuthorizationPrincipal) {
		if p == nil {
			return
		}
		p.Allow = filter(p.Allow)
		p.Deny = filter(p.Deny)
	}
	for _, principal := range cfg.Authorization.Agents {
		filterPrincipal(principal)
	}
	filterPrincipal(cfg.Authorization.Stdio)
	filterPrincipal(cfg.Authorization.Anonymous)
}

// serverEnable enables the named upstream server.
func (a *App) serverEnable(args []string) error {
	return a.serverSetEnabled("server enable", args, true)
}

// serverDisable disables the named upstream server.
func (a *App) serverDisable(args []string) error {
	return a.serverSetEnabled("server disable", args, false)
}

// ============================================================================
// Shared enable/disable implementation
// ============================================================================

// serverSetEnabled sets the named server's Enabled field and saves the config.
func (a *App) serverSetEnabled(commandName string, args []string, enabled bool) error {
	fs := newFlagSet(commandName)
	var common commonFlags
	common.register(fs)
	action := "enable"
	if !enabled {
		action = "disable"
	}
	usage := fmt.Sprintf("outpost server %s <name>", action)
	serverName, err := parseOne(fs, args, "server name", usage)
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(true)
	if err != nil {
		return err
	}
	srv, ok := cfg.Servers[serverName]
	if !ok {
		return fmt.Errorf("unknown server %q", serverName)
	}
	srv.Enabled = enabled
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	fmt.Fprintf(a.out, "%s server %q\n", state, serverName)
	return nil
}
