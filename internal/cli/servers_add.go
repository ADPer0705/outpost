package cli

import (
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

// ============================================================================
// 1. Flags
// ============================================================================

type serverAddFlags struct {
	transport string
	command   string
	url       string
	dir       string
	restart   string
	timeout   time.Duration

	sandboxMode    string
	sandboxNetwork string
	noSandbox      bool
	sandboxRead    stringList
	sandboxWrite   stringList
	sandboxEnv     stringList

	bearerCredential       string
	oauthMode              bool
	clientID               string
	clientSecretCredential string
	redirectURL            string
	tokenFile              string

	argsFlags   stringList
	envFlags    stringList
	headerFlags stringList
	scopeFlags  stringList
}

func registerServerAddFlags(fs *flag.FlagSet) *serverAddFlags {
	f := &serverAddFlags{}
	fs.StringVar(&f.transport, "transport", "", "transport: stdio or http (inferred from --command/--url)")
	fs.StringVar(&f.command, "command", "", "command to launch (stdio)")
	fs.StringVar(&f.url, "url", "", "endpoint URL (http)")
	fs.StringVar(&f.dir, "dir", "", "working directory (stdio)")
	fs.StringVar(&f.restart, "restart", config.RestartOnFailure, "restart policy: on-failure, always, never")
	fs.DurationVar(&f.timeout, "timeout", 0, "upstream request timeout (e.g. 60s)")

	fs.StringVar(&f.sandboxMode, "sandbox-mode", "", "stdio sandbox mode: enforce or off (default: config)")
	fs.StringVar(&f.sandboxNetwork, "sandbox-network", "", "sandbox network: none or host (default: config)")
	fs.BoolVar(&f.noSandbox, "no-sandbox", false, "run this stdio server without an OS sandbox (same as --sandbox-mode off)")
	fs.Var(&f.sandboxRead, "sandbox-read", "read-only host path granted to the stdio sandbox (repeatable)")
	fs.Var(&f.sandboxWrite, "sandbox-write", "read-write host path granted to the stdio sandbox (repeatable)")
	fs.Var(&f.sandboxEnv, "sandbox-inherit-env", "host environment variable to inherit in the stdio sandbox (repeatable)")

	fs.StringVar(&f.bearerCredential, "bearer-credential", "", "credential name for Authorization: Bearer (http)")
	fs.BoolVar(&f.oauthMode, "oauth", false, "use OAuth authorization-code auth (http)")
	fs.StringVar(&f.clientID, "client-id", "", "pre-registered OAuth client ID; omit for dynamic registration")
	fs.StringVar(&f.clientSecretCredential, "client-secret-credential", "", "credential name holding the OAuth client secret")
	fs.StringVar(&f.redirectURL, "redirect-url", "", "loopback OAuth callback URL (http)")
	fs.StringVar(&f.tokenFile, "token-file", "", "OAuth token file path (relative to the config directory)")

	fs.Var(&f.argsFlags, "arg", "argument for the command (repeatable)")
	fs.Var(&f.envFlags, "env", "environment variable KEY=VALUE (repeatable)")
	fs.Var(&f.headerFlags, "header", "HTTP header KEY=VALUE (repeatable)")
	fs.Var(&f.scopeFlags, "scope", "OAuth scope (repeatable)")
	return f
}

// ============================================================================
// 2. Validation
// ============================================================================

func (f *serverAddFlags) validate() (string, error) {
	tr := f.transport
	if tr == "" {
		switch {
		case f.command != "" && f.url != "":
			return "", usageErrorf("server add: supply either --command (stdio) or --url (http), not both")
		case f.command != "":
			tr = config.TransportStdio
		case f.url != "":
			tr = config.TransportHTTP
		default:
			return "", usageErrorf("server add: supply --command (stdio) or --url (http)")
		}
	}
	switch tr {
	case config.TransportStdio:
		if f.url != "" {
			return "", usageErrorf("server add: --url is only valid with --transport http")
		}
		if len(f.headerFlags) > 0 {
			return "", usageErrorf("server add: --header is only valid with --transport http")
		}
		if f.command == "" {
			return "", usageErrorf("server add: stdio transport requires --command")
		}
	case config.TransportHTTP:
		if f.command != "" || len(f.argsFlags) > 0 || len(f.envFlags) > 0 || f.dir != "" {
			return "", usageErrorf("server add: --command, --arg, --env and --dir are only valid with --transport stdio")
		}
		if f.url == "" {
			return "", usageErrorf("server add: http transport requires --url")
		}
	default:
		return "", usageErrorf("server add: unknown transport %q", tr)
	}

	hasOAuthFlags := f.clientID != "" || f.clientSecretCredential != "" || len(f.scopeFlags) > 0 ||
		f.redirectURL != "" || f.tokenFile != ""
	if f.bearerCredential != "" && (f.oauthMode || hasOAuthFlags) {
		return "", usageErrorf("server add: --bearer-credential cannot be combined with OAuth flags")
	}
	if hasOAuthFlags && !f.oauthMode {
		return "", usageErrorf("server add: --client-id, --client-secret-credential, --scope, --redirect-url and --token-file require --oauth")
	}
	if f.clientSecretCredential != "" && f.clientID == "" {
		return "", usageErrorf("server add: --client-secret-credential requires --client-id")
	}
	if tr == config.TransportStdio && (f.bearerCredential != "" || f.oauthMode || hasOAuthFlags) {
		return "", usageErrorf("server add: authentication flags require --transport http")
	}

	hasSandboxFlags := f.sandboxMode != "" || f.sandboxNetwork != "" || f.noSandbox ||
		len(f.sandboxRead) > 0 || len(f.sandboxWrite) > 0 || len(f.sandboxEnv) > 0
	if tr != config.TransportStdio && hasSandboxFlags {
		return "", usageErrorf("server add: sandbox flags are only valid with --transport stdio")
	}
	if f.noSandbox && f.sandboxMode != "" {
		return "", usageErrorf("server add: --no-sandbox cannot be combined with --sandbox-mode")
	}
	if f.sandboxMode != "" && f.sandboxMode != config.SandboxModeEnforce && f.sandboxMode != config.SandboxModeOff {
		return "", usageErrorf("server add: --sandbox-mode must be enforce or off")
	}
	if f.sandboxNetwork != "" && f.sandboxNetwork != config.SandboxNetworkNone && f.sandboxNetwork != config.SandboxNetworkHost {
		return "", usageErrorf("server add: --sandbox-network must be none or host")
	}
	return tr, nil
}

// ============================================================================
// 3. Build
// ============================================================================

func (f *serverAddFlags) server(tr string) (*config.Server, error) {
	env, err := parseStringMap(f.envFlags)
	if err != nil {
		return nil, err
	}
	headers, err := parseStringMap(f.headerFlags)
	if err != nil {
		return nil, err
	}

	srv := &config.Server{
		Enabled:   true,
		Transport: tr,
		Command:   f.command,
		Args:      f.argsFlags,
		Env:       env,
		Dir:       f.dir,
		URL:       f.url,
		Headers:   headers,
		Restart:   f.restart,
		Timeout:   config.Duration(f.timeout),
	}
	switch {
	case f.bearerCredential != "":
		srv.Auth = config.Auth{Type: config.AuthTypeBearer, Token: credential.Ref(f.bearerCredential)}
	case f.oauthMode:
		srv.Auth = config.Auth{
			Type:        config.AuthTypeOAuth,
			ClientID:    f.clientID,
			Scopes:      append([]string(nil), f.scopeFlags...),
			RedirectURL: f.redirectURL,
			TokenFile:   f.tokenFile,
		}
		if f.clientSecretCredential != "" {
			srv.Auth.ClientSecret = credential.Ref(f.clientSecretCredential)
		}
	}
	if hasSandboxFlags(f) {
		mode := f.sandboxMode
		if f.noSandbox {
			mode = config.SandboxModeOff
		}
		sb := &config.Sandbox{Mode: mode, Network: f.sandboxNetwork}
		for _, path := range f.sandboxRead {
			clean, err := cleanSandboxFlag(path)
			if err != nil {
				return nil, err
			}
			sb.Read = append(sb.Read, clean)
		}
		for _, path := range f.sandboxWrite {
			clean, err := cleanSandboxFlag(path)
			if err != nil {
				return nil, err
			}
			sb.Write = append(sb.Write, clean)
		}
		sb.Env.Inherit = append([]string(nil), f.sandboxEnv...)
		srv.Sandbox = sb
	}
	return srv, nil
}

// ============================================================================
// 4. Command
// ============================================================================

// serverAdd adds an upstream server definition to the config.
func (a *App) serverAdd(args []string) error {
	fs := newFlagSet("server add")
	var common commonFlags
	common.register(fs)
	flags := registerServerAddFlags(fs)

	name, err := parseOne(fs, args, "server name", "outpost server add [flags] <name>")
	if err != nil {
		return err
	}
	tr, err := flags.validate()
	if err != nil {
		return err
	}

	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	if _, exists := cfg.Servers[name]; exists {
		return fmt.Errorf("server %q already exists", name)
	}
	srv, err := flags.server(tr)
	if err != nil {
		return err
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

// ============================================================================
// 5. Helpers
// ============================================================================

func hasSandboxFlags(f *serverAddFlags) bool {
	return f.sandboxMode != "" || f.sandboxNetwork != "" || f.noSandbox ||
		len(f.sandboxRead) > 0 || len(f.sandboxWrite) > 0 || len(f.sandboxEnv) > 0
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
