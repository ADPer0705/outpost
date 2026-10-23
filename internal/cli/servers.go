// ============================================================================
// File: servers.go
// Purpose: Implement the "outpost server" command group.
// ============================================================================

package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/ADPer0705/outpost/internal/sandbox"
)

// ============================================================================
// Section: Command group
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
// Section: Subcommands
// ============================================================================

// serverAdd adds an upstream server definition to the config.
func (a *App) serverAdd(args []string) error {
	fs := newFlagSet("server add")
	var common commonFlags
	common.register(fs)
	transport := fs.String("transport", "", "transport: stdio or http (inferred from --command/--url)")
	commandLine := fs.String("command", "", "command to launch (stdio)")
	url := fs.String("url", "", "endpoint URL (http)")
	dir := fs.String("dir", "", "working directory (stdio)")
	restart := fs.String("restart", config.RestartOnFailure, "restart policy: on-failure, always, never")
	timeout := fs.Duration("timeout", 0, "upstream request timeout (e.g. 60s)")
	sandboxMode := fs.String("sandbox-mode", "", "stdio sandbox mode: enforce or off (default: config)")
	sandboxNetwork := fs.String("sandbox-network", "", "sandbox network: none or host (default: config)")
	noSandbox := fs.Bool("no-sandbox", false, "run this stdio server without an OS sandbox (same as --sandbox-mode off)")
	var sandboxRead, sandboxWrite, sandboxEnv stringList
	fs.Var(&sandboxRead, "sandbox-read", "read-only host path granted to the stdio sandbox (repeatable)")
	fs.Var(&sandboxWrite, "sandbox-write", "read-write host path granted to the stdio sandbox (repeatable)")
	fs.Var(&sandboxEnv, "sandbox-inherit-env", "host environment variable to inherit in the stdio sandbox (repeatable)")
	bearerCredential := fs.String("bearer-credential", "", "credential name for Authorization: Bearer (http)")
	oauthMode := fs.Bool("oauth", false, "use OAuth authorization-code auth (http)")
	clientID := fs.String("client-id", "", "pre-registered OAuth client ID; omit for dynamic registration")
	clientSecretCredential := fs.String("client-secret-credential", "", "credential name holding the OAuth client secret")
	redirectURL := fs.String("redirect-url", "", "loopback OAuth callback URL (http)")
	tokenFile := fs.String("token-file", "", "OAuth token file path (relative to the config directory)")
	var argsFlags, envFlags, headerFlags, scopeFlags stringList
	fs.Var(&argsFlags, "arg", "argument for the command (repeatable)")
	fs.Var(&envFlags, "env", "environment variable KEY=VALUE (repeatable)")
	fs.Var(&headerFlags, "header", "HTTP header KEY=VALUE (repeatable)")
	fs.Var(&scopeFlags, "scope", "OAuth scope (repeatable)")

	name, err := parseOne(fs, args, "server name", "outpost server add [flags] <name>")
	if err != nil {
		return err
	}

	tr := *transport
	if tr == "" {
		switch {
		case *commandLine != "" && *url != "":
			return usageErrorf("server add: supply either --command (stdio) or --url (http), not both")
		case *commandLine != "":
			tr = config.TransportStdio
		case *url != "":
			tr = config.TransportHTTP
		default:
			return usageErrorf("server add: supply --command (stdio) or --url (http)")
		}
	}
	switch tr {
	case config.TransportStdio:
		if *url != "" {
			return usageErrorf("server add: --url is only valid with --transport http")
		}
		if len(headerFlags) > 0 {
			return usageErrorf("server add: --header is only valid with --transport http")
		}
		if *commandLine == "" {
			return usageErrorf("server add: stdio transport requires --command")
		}
	case config.TransportHTTP:
		if *commandLine != "" || len(argsFlags) > 0 || len(envFlags) > 0 || *dir != "" {
			return usageErrorf("server add: --command, --arg, --env and --dir are only valid with --transport stdio")
		}
		if *url == "" {
			return usageErrorf("server add: http transport requires --url")
		}
	default:
		return usageErrorf("server add: unknown transport %q", tr)
	}
	hasOAuthFlags := *clientID != "" || *clientSecretCredential != "" || len(scopeFlags) > 0 ||
		*redirectURL != "" || *tokenFile != ""
	if *bearerCredential != "" && (*oauthMode || hasOAuthFlags) {
		return usageErrorf("server add: --bearer-credential cannot be combined with OAuth flags")
	}
	if hasOAuthFlags && !*oauthMode {
		return usageErrorf("server add: --client-id, --client-secret-credential, --scope, --redirect-url and --token-file require --oauth")
	}
	if *clientSecretCredential != "" && *clientID == "" {
		return usageErrorf("server add: --client-secret-credential requires --client-id")
	}
	if tr == config.TransportStdio && (*bearerCredential != "" || *oauthMode || hasOAuthFlags) {
		return usageErrorf("server add: authentication flags require --transport http")
	}
	hasSandboxFlags := *sandboxMode != "" || *sandboxNetwork != "" || *noSandbox ||
		len(sandboxRead) > 0 || len(sandboxWrite) > 0 || len(sandboxEnv) > 0
	if tr != config.TransportStdio && hasSandboxFlags {
		return usageErrorf("server add: sandbox flags are only valid with --transport stdio")
	}
	if *noSandbox && *sandboxMode != "" {
		return usageErrorf("server add: --no-sandbox cannot be combined with --sandbox-mode")
	}
	if *sandboxMode != "" && *sandboxMode != config.SandboxModeEnforce && *sandboxMode != config.SandboxModeOff {
		return usageErrorf("server add: --sandbox-mode must be enforce or off")
	}
	if *sandboxNetwork != "" && *sandboxNetwork != config.SandboxNetworkNone && *sandboxNetwork != config.SandboxNetworkHost {
		return usageErrorf("server add: --sandbox-network must be none or host")
	}

	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	if _, exists := cfg.Servers[name]; exists {
		return fmt.Errorf("server %q already exists", name)
	}
	env, err := parseStringMap(envFlags)
	if err != nil {
		return err
	}
	headers, err := parseStringMap(headerFlags)
	if err != nil {
		return err
	}

	srv := &config.Server{
		Enabled:   true,
		Transport: tr,
		Command:   *commandLine,
		Args:      argsFlags,
		Env:       env,
		Dir:       *dir,
		URL:       *url,
		Headers:   headers,
		Restart:   *restart,
		Timeout:   config.Duration(*timeout),
	}
	switch {
	case *bearerCredential != "":
		srv.Auth = config.Auth{Type: config.AuthTypeBearer, Token: credential.Ref(*bearerCredential)}
	case *oauthMode:
		srv.Auth = config.Auth{
			Type:        config.AuthTypeOAuth,
			ClientID:    *clientID,
			Scopes:      append([]string(nil), scopeFlags...),
			RedirectURL: *redirectURL,
			TokenFile:   *tokenFile,
		}
		if *clientSecretCredential != "" {
			srv.Auth.ClientSecret = credential.Ref(*clientSecretCredential)
		}
	}
	if hasSandboxFlags {
		mode := *sandboxMode
		if *noSandbox {
			mode = config.SandboxModeOff
		}
		sb := &config.Sandbox{Mode: mode, Network: *sandboxNetwork}
		for _, path := range sandboxRead {
			clean, err := cleanSandboxFlag(path)
			if err != nil {
				return err
			}
			sb.Read = append(sb.Read, clean)
		}
		for _, path := range sandboxWrite {
			clean, err := cleanSandboxFlag(path)
			if err != nil {
				return err
			}
			sb.Write = append(sb.Write, clean)
		}
		sb.Env.Inherit = append([]string(nil), sandboxEnv...)
		srv.Sandbox = sb
	}
	cfg.Servers[name] = srv
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(resolved); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "added server %q (%s); config: %s\n", name, srv.Transport, resolved)
	return nil
}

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

// cleanSandboxFlag converts a CLI filesystem grant to an absolute, clean path.
func cleanSandboxFlag(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", usageErrorf("server add: sandbox paths must not be empty")
	}
	if strings.Contains(path, "${") {
		return "", usageErrorf("server add: sandbox paths must be literal absolute paths")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(absolute), nil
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
// Section: Shared enable/disable implementation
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
