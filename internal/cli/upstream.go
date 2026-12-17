package cli

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// === Types ===================================================================

// upstreamFlagOpts holds CLI flag values shared between `outpost upstream add`
// and `outpost upstream set`.
type upstreamFlagOpts struct {
	url              string
	trust            string
	sensitivity      string
	allowLoopback    bool
	envs             []string
	headers          []string
	unsetEnvs        []string
	unsetHeaders     []string
	noSandbox        bool
	roBinds          []string
	rwBinds          []string
	network          bool
	allowDomains     []string
	noSeccomp        bool
	noLandlock       bool
	memoryMaxMB      int
	maxOpenFiles     int
	mode             string
	idleTimeout      string
	maxRestarts      int
	restartWindow    string
	caFile           string
	clientCert       string
	clientKey        string
	oauthTokenURL    string
	oauthClientID    string
	oauthClientSec   string
	oauthResource    string
	oauthScopes      []string
	oauthGrantType   string
	oauthSubjectTok  string
	noDefaultROBinds bool
	noReload         bool
}

// === Commands ================================================================

// newUpstreamCmd builds `outpost upstream` (`ls`, `show`, `add`, `set`, `rm`,
// `start`, `stop`, `restart`) for configuring and controlling MCP upstream
// servers. Registered in [NewRootCmd].
func newUpstreamCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "upstream",
		GroupID: "access",
		Short:   "Configure and manage MCP upstream servers",
	}

	cmd.AddCommand(
		newUpstreamLsCmd(),
		newUpstreamShowCmd(),
		newUpstreamAddCmd(),
		newUpstreamSetCmd(),
		newUpstreamRmCmd(),
		newUpstreamActionCmd("start", "Start an upstream server"),
		newUpstreamActionCmd("stop", "Stop a running upstream server"),
		newUpstreamActionCmd("restart", "Restart an upstream server"),
	)
	return cmd
}

// newUpstreamActionCmd builds a lifecycle control subcommand (`start`, `stop`,
// or `restart`) that sends an upstream action over the daemon control socket.
func newUpstreamActionCmd(action, desc string) *cobra.Command {
	return &cobra.Command{
		Use:               action + " <name>",
		Short:             desc,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeUpstreamNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("upstream name must not be empty")
			}
			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			defer client.Close()

			if err := client.UpstreamAction(name, action); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status":   "ok",
					"upstream": name,
					"action":   action,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Upstream %q: %s OK\n", name, action)
			return err
		},
	}
}

// newUpstreamLsCmd builds `outpost upstream ls`, merging configured upstreams
// from `outpost.yaml` with live supervisor state from a running daemon.
func newUpstreamLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List configured upstreams and live daemon state when running",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			liveByName, err := fetchLiveUpstreams(cmd)
			if err != nil {
				return err
			}

			seen := make(map[string]struct{}, len(cfg.Upstreams))
			list := make([]control.UpstreamStatus, 0, len(cfg.Upstreams))
			for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
				seen[name] = struct{}{}
				if st, ok := liveByName[name]; ok {
					list = append(list, st)
					continue
				}
				list = append(list, control.UpstreamStatus{
					Name:      name,
					Transport: cfg.Upstreams[name].Transport,
					State:     "offline",
				})
			}
			for _, name := range slices.Sorted(maps.Keys(liveByName)) {
				if _, ok := seen[name]; !ok {
					list = append(list, liveByName[name])
				}
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"upstreams": list})
			}
			return printUpstreamsText(cmd.OutOrStdout(), list)
		},
	}
}

// newUpstreamShowCmd builds `outpost upstream show <name>`, printing an
// upstream's YAML configuration and live supervisor status when available.
func newUpstreamShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "show <name>",
		Short:             "Show full configuration and live state for an upstream",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeUpstreamNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("upstream name must not be empty")
			}
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			uCfg, ok := cfg.Upstreams[name]
			if !ok {
				return fmt.Errorf("upstream %q not found", name)
			}

			liveByName, err := fetchLiveUpstreams(cmd)
			if err != nil {
				return err
			}
			var liveStatus *control.UpstreamStatus
			if st, exists := liveByName[name]; exists {
				liveStatus = &st
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"name":   name,
					"config": uCfg,
					"status": liveStatus,
				})
			}
			return printUpstreamShowText(cmd.OutOrStdout(), name, uCfg, liveStatus)
		},
	}
}

// newUpstreamAddCmd builds `outpost upstream add <name>`, registering a
// sandboxed `stdio` or `streamable_http` upstream in `outpost.yaml`.
func newUpstreamAddCmd() *cobra.Command {
	var o upstreamFlagOpts
	cmd := &cobra.Command{
		Use:   "add <name> (--url URL | -- <cmd> [args...])",
		Short: "Register a new sandboxed stdio or streamable_http upstream",
		Long: "Add a new MCP upstream server to outpost.yaml with safe defaults\n" +
			"(trust=untrusted, sensitivity=internal, mode=on_demand, sandbox enabled\n" +
			"with network=false for stdio).",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := validateUpstreamArgName(args[0])
			if err != nil {
				return err
			}

			dashIdx := cmd.ArgsLenAtDash()
			hasURL := cmd.Flags().Changed("url")
			hasCmd := dashIdx != -1

			if hasURL && hasCmd {
				return errors.New("specify either --url or -- <cmd> [args...], not both")
			}
			if !hasURL && !hasCmd {
				return errors.New(
					"specify --url <URL> for HTTP or -- <cmd> [args...] for stdio",
				)
			}
			if !hasCmd && len(args) != 1 {
				return fmt.Errorf("unexpected arguments before --: %v", args[1:])
			}
			if hasCmd && (dashIdx != 1 || len(args) < 2) {
				return errors.New("usage: outpost upstream add <name> -- <cmd> [args...]")
			}

			envs, err := parseKVFlags(o.envs)
			if err != nil {
				return err
			}
			hdrs, err := parseKVFlags(o.headers)
			if err != nil {
				return err
			}

			u := config.UpstreamConfig{
				Trust:         "untrusted",
				Sensitivity:   "internal",
				AllowLoopback: o.allowLoopback,
				Env:           envs,
				Headers:       hdrs,
				Lifecycle: config.LifecycleConfig{
					Mode:          "on_demand",
					IdleTimeout:   "10m",
					MaxRestarts:   5,
					RestartWindow: "1m",
				},
				TLS: config.TLSConfig{
					CAFile:     strings.TrimSpace(o.caFile),
					ClientCert: strings.TrimSpace(o.clientCert),
					ClientKey:  strings.TrimSpace(o.clientKey),
				},
			}
			if hasURL {
				u.Transport = "streamable_http"
				u.URL = strings.TrimSpace(o.url)
				u.Sandbox = config.SandboxConfig{
					Network:        o.network || len(o.allowDomains) > 0,
					AllowedDomains: slices.Clone(o.allowDomains),
				}
			} else {
				u.Transport = "stdio"
				u.Command = args[1]
				u.Args = slices.Clone(args[2:])
				var roBinds []string
				if !o.noDefaultROBinds {
					roBinds = config.DefaultSandboxROBinds()
				}
				roBinds = append(roBinds, o.roBinds...)
				u.Sandbox = config.SandboxConfig{
					Enabled:        !o.noSandbox,
					ROBinds:        roBinds,
					RWBinds:        slices.Clone(o.rwBinds),
					Network:        o.network || len(o.allowDomains) > 0,
					AllowedDomains: slices.Clone(o.allowDomains),
					MemoryMaxMB:    o.memoryMaxMB,
					MaxOpenFiles:   o.maxOpenFiles,
					Seccomp:        new(!o.noSeccomp),
					Landlock:       new(!o.noLandlock),
				}
			}

			f := cmd.Flags()
			if f.Changed("trust") {
				u.Trust = strings.ToLower(strings.TrimSpace(o.trust))
			}
			if f.Changed("sensitivity") {
				u.Sensitivity = strings.ToLower(strings.TrimSpace(o.sensitivity))
			}
			if f.Changed("mode") {
				u.Lifecycle.Mode = strings.ToLower(strings.TrimSpace(o.mode))
			}
			if f.Changed("idle-timeout") {
				u.Lifecycle.IdleTimeout = strings.TrimSpace(o.idleTimeout)
			}
			if f.Changed("max-restarts") {
				u.Lifecycle.MaxRestarts = o.maxRestarts
			}
			if f.Changed("restart-window") {
				u.Lifecycle.RestartWindow = strings.TrimSpace(o.restartWindow)
			}
			applyOAuthFlags(cmd, &u, &o)

			res, err := applyConfigChange(cmd, o.noReload, func(cfg *config.Config) error {
				if _, exists := cfg.Upstreams[name]; exists {
					return fmt.Errorf("upstream %q already exists", name)
				}
				if cfg.Upstreams == nil {
					cfg.Upstreams = make(map[string]config.UpstreamConfig)
				}
				cfg.Upstreams[name] = u
				return nil
			})
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":    "added",
					"name":      name,
					"transport": u.Transport,
					"reloaded":  res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Added upstream %q (%s)\n",
				name, u.Transport,
			); err != nil {
				return err
			}
			printReloadNote(cmd, o.noReload, res.Reloaded)
			return nil
		},
	}
	bindUpstreamCommonFlags(cmd, &o, true)
	return cmd
}

// newUpstreamSetCmd builds `outpost upstream set <name>`, updating only the
// flags explicitly passed on the command line for an existing upstream.
func newUpstreamSetCmd() *cobra.Command {
	var o upstreamFlagOpts
	cmd := &cobra.Command{
		Use:               "set <name> [-- <cmd> [args...]]",
		Short:             "Update settings on an existing upstream",
		Args:              cobra.MinimumNArgs(1),
		ValidArgsFunction: completeUpstreamNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("upstream name must not be empty")
			}

			dashIdx := cmd.ArgsLenAtDash()
			hasURL := cmd.Flags().Changed("url")
			hasCmd := dashIdx != -1
			if hasURL && hasCmd {
				return errors.New("specify either --url or -- <cmd> [args...], not both")
			}
			if !hasCmd && len(args) != 1 {
				return fmt.Errorf("unexpected arguments: %v", args[1:])
			}
			if hasCmd && (dashIdx != 1 || len(args) < 2) {
				return errors.New("usage: outpost upstream set <name> -- <cmd> [args...]")
			}

			addEnvs, err := parseKVFlags(o.envs)
			if err != nil {
				return err
			}
			addHdrs, err := parseKVFlags(o.headers)
			if err != nil {
				return err
			}

			res, err := applyConfigChange(cmd, o.noReload, func(cfg *config.Config) error {
				u, exists := cfg.Upstreams[name]
				if !exists {
					return fmt.Errorf("upstream %q not found", name)
				}

				f := cmd.Flags()
				if hasCmd {
					if u.Transport != "stdio" {
						return fmt.Errorf(
							"cannot set stdio command on %s upstream %q",
							u.Transport, name,
						)
					}
					u.Command = args[1]
					u.Args = slices.Clone(args[2:])
				}
				if hasURL {
					if u.Transport != "streamable_http" {
						return fmt.Errorf(
							"cannot set --url on %s upstream %q",
							u.Transport, name,
						)
					}
					u.URL = strings.TrimSpace(o.url)
				}
				if f.Changed("trust") {
					u.Trust = strings.ToLower(strings.TrimSpace(o.trust))
				}
				if f.Changed("sensitivity") {
					u.Sensitivity = strings.ToLower(strings.TrimSpace(o.sensitivity))
				}
				if f.Changed("allow-loopback") {
					u.AllowLoopback = o.allowLoopback
				}

				if len(addEnvs) > 0 {
					if u.Env == nil {
						u.Env = make(map[string]string, len(addEnvs))
					}
					maps.Copy(u.Env, addEnvs)
				}
				for _, k := range o.unsetEnvs {
					delete(u.Env, strings.TrimSpace(k))
				}
				if len(addHdrs) > 0 {
					if u.Headers == nil {
						u.Headers = make(map[string]string, len(addHdrs))
					}
					maps.Copy(u.Headers, addHdrs)
				}
				for _, k := range o.unsetHeaders {
					delete(u.Headers, strings.TrimSpace(k))
				}

				if f.Changed("no-sandbox") {
					u.Sandbox.Enabled = !o.noSandbox
				}
				if f.Changed("ro-bind") {
					u.Sandbox.ROBinds = slices.Clone(o.roBinds)
				}
				if f.Changed("rw-bind") {
					u.Sandbox.RWBinds = slices.Clone(o.rwBinds)
				}
				if f.Changed("network") {
					u.Sandbox.Network = o.network
				}
				if f.Changed("allow-domain") {
					u.Sandbox.AllowedDomains = slices.Clone(o.allowDomains)
					if len(o.allowDomains) > 0 && !f.Changed("network") {
						u.Sandbox.Network = true
					}
				}
				if f.Changed("no-seccomp") {
					u.Sandbox.Seccomp = new(!o.noSeccomp)
				}
				if f.Changed("no-landlock") {
					u.Sandbox.Landlock = new(!o.noLandlock)
				}
				if f.Changed("memory-max-mb") {
					u.Sandbox.MemoryMaxMB = o.memoryMaxMB
				}
				if f.Changed("max-open-files") {
					u.Sandbox.MaxOpenFiles = o.maxOpenFiles
				}

				if f.Changed("mode") {
					u.Lifecycle.Mode = strings.ToLower(strings.TrimSpace(o.mode))
				}
				if f.Changed("idle-timeout") {
					u.Lifecycle.IdleTimeout = strings.TrimSpace(o.idleTimeout)
				}
				if f.Changed("max-restarts") {
					u.Lifecycle.MaxRestarts = o.maxRestarts
				}
				if f.Changed("restart-window") {
					u.Lifecycle.RestartWindow = strings.TrimSpace(o.restartWindow)
				}

				if f.Changed("ca-file") {
					u.TLS.CAFile = strings.TrimSpace(o.caFile)
				}
				if f.Changed("client-cert") {
					u.TLS.ClientCert = strings.TrimSpace(o.clientCert)
				}
				if f.Changed("client-key") {
					u.TLS.ClientKey = strings.TrimSpace(o.clientKey)
				}

				applyOAuthFlags(cmd, &u, &o)
				cfg.Upstreams[name] = u
				return nil
			})
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "updated",
					"name":     name,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Updated upstream %q\n", name); err != nil {
				return err
			}
			printReloadNote(cmd, o.noReload, res.Reloaded)
			return nil
		},
	}
	bindUpstreamCommonFlags(cmd, &o, false)
	return cmd
}

// newUpstreamRmCmd builds `outpost upstream rm <name>`, removing an upstream
// from `outpost.yaml` and warning when policy rules still reference it.
func newUpstreamRmCmd() *cobra.Command {
	var noReload bool
	cmd := &cobra.Command{
		Use:               "rm <name>",
		Short:             "Remove an upstream from outpost.yaml",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeUpstreamNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("upstream name must not be empty")
			}

			warnings := []string{}
			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				if _, exists := cfg.Upstreams[name]; !exists {
					return fmt.Errorf("upstream %q not found", name)
				}
				delete(cfg.Upstreams, name)

				for _, pName := range slices.Sorted(maps.Keys(cfg.Policies)) {
					for idx, rule := range cfg.Policies[pName].Rules {
						if strings.TrimSpace(rule.Upstream) == name {
							warnings = append(warnings, fmt.Sprintf(
								"policy %q rule[%d] still references removed upstream %q",
								pName, idx, name,
							))
						}
					}
				}
				return nil
			})
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "deleted",
					"name":     name,
					"reloaded": res.Reloaded,
					"warnings": warnings,
				})
			}
			for _, w := range warnings {
				cmd.PrintErrf("warning: %s\n", w)
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed upstream %q\n", name); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// === Helpers =================================================================

// fetchLiveUpstreams queries the running daemon for live upstream statuses,
// ignoring dial errors on default sockets while propagating explicit `--socket`
// or server errors.
func fetchLiveUpstreams(cmd *cobra.Command) (map[string]control.UpstreamStatus, error) {
	sock, err := resolveSocketPath(cmd)
	if err != nil {
		return nil, err
	}
	client := control.NewClient(sock)
	defer client.Close()

	live, err := client.Upstreams()
	if err != nil {
		explicitSock := cmd != nil && cmd.Flags().Changed("socket")
		if explicitSock || !isDaemonUnreachableError(err) {
			return nil, err
		}
		return map[string]control.UpstreamStatus{}, nil
	}
	byName := make(map[string]control.UpstreamStatus, len(live))
	for _, u := range live {
		byName[u.Name] = u
	}
	return byName, nil
}

// printUpstreamsText writes aligned upstream summary rows for `outpost
// upstream ls`.
func printUpstreamsText(w io.Writer, list []control.UpstreamStatus) error {
	if len(list) == 0 {
		_, err := fmt.Fprintln(w, "No upstreams configured.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, u := range list {
		errCol := ""
		if u.LastError != "" {
			errCol = "\terror=" + escapeTerminalText(u.LastError)
		}
		if _, err := fmt.Fprintf(
			tw,
			"%s\t%s\tstate=%s\tpid=%d\ttools=%d\trestarts=%d%s\n",
			u.Name, u.Transport, u.State, u.PID, u.ToolCount, u.RestartCount, errCol,
		); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// printUpstreamShowText marshals an upstream configuration to YAML and writes
// its live runtime summary line for `outpost upstream show`.
func printUpstreamShowText(
	w io.Writer,
	name string,
	uCfg config.UpstreamConfig,
	liveStatus *control.UpstreamStatus,
) error {
	raw, err := yaml.Marshal(map[string]config.UpstreamConfig{name: uCfg})
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if liveStatus == nil {
		_, err := fmt.Fprintln(w, "live: offline")
		return err
	}
	errSuffix := ""
	if liveStatus.LastError != "" {
		errSuffix = " error=" + escapeTerminalText(liveStatus.LastError)
	}
	_, err = fmt.Fprintf(
		w,
		"live: state=%s pid=%d tools=%d restarts=%d%s\n",
		liveStatus.State,
		liveStatus.PID,
		liveStatus.ToolCount,
		liveStatus.RestartCount,
		errSuffix,
	)
	return err
}

// bindUpstreamCommonFlags binds transport, sandbox, lifecycle, TLS, OAuth, and
// reload flags common to `upstream add` and `upstream set`.
func bindUpstreamCommonFlags(cmd *cobra.Command, o *upstreamFlagOpts, isAdd bool) {
	f := cmd.Flags()
	f.StringVar(&o.url, "url", "", "streamable HTTP upstream URL")
	f.StringVar(
		&o.trust,
		"trust",
		"",
		"IFC trust level (trusted | semi_trusted | untrusted)",
	)
	f.StringVar(
		&o.sensitivity,
		"sensitivity",
		"",
		"IFC sensitivity label (public | internal | confidential | secret)",
	)
	f.BoolVar(&o.allowLoopback, "allow-loopback", false, "allow loopback URLs in SafeDialer")
	f.StringArrayVar(&o.envs, "env", nil, "environment variable KEY=VALUE (repeatable)")
	f.StringArrayVar(&o.headers, "header", nil, "HTTP header KEY=VALUE (repeatable)")
	if isAdd {
		f.BoolVar(
			&o.noDefaultROBinds,
			"no-default-ro-binds",
			false,
			"omit default system read-only binds for stdio sandboxes",
		)
	} else {
		f.StringArrayVar(&o.unsetEnvs, "unset-env", nil, "remove environment key (repeatable)")
		f.StringArrayVar(&o.unsetHeaders, "unset-header", nil, "remove header key (repeatable)")
	}

	f.BoolVar(&o.noSandbox, "no-sandbox", false, "disable bwrap isolation for stdio upstream")
	f.StringArrayVar(&o.roBinds, "ro-bind", nil, "extra read-only sandbox bind path (repeatable)")
	f.StringArrayVar(&o.rwBinds, "rw-bind", nil, "read-write sandbox bind path (repeatable)")
	f.BoolVar(&o.network, "network", false, "allow outbound network access in stdio sandbox")
	f.StringArrayVar(
		&o.allowDomains,
		"allow-domain",
		nil,
		"allowed outbound domain for stdio sandbox (enables --network; repeatable)",
	)
	f.BoolVar(&o.noSeccomp, "no-seccomp", false, "disable seccomp-BPF sandbox filter")
	f.BoolVar(&o.noLandlock, "no-landlock", false, "disable Landlock VFS sandbox rules")
	f.IntVar(&o.memoryMaxMB, "memory-max-mb", 0, "sandbox memory limit in MiB")
	f.IntVar(&o.maxOpenFiles, "max-open-files", 0, "sandbox open-file descriptor limit")

	f.StringVar(&o.mode, "mode", "", "lifecycle mode (eager | on_demand)")
	f.StringVar(&o.idleTimeout, "idle-timeout", "", "on-demand idle timeout duration (e.g. 10m)")
	f.IntVar(&o.maxRestarts, "max-restarts", 0, "max restarts within restart window")
	f.StringVar(&o.restartWindow, "restart-window", "", "restart counter window (e.g. 1m)")

	f.StringVar(&o.caFile, "ca-file", "", "custom TLS CA certificate path")
	f.StringVar(&o.clientCert, "client-cert", "", "mTLS client certificate path")
	f.StringVar(&o.clientKey, "client-key", "", "mTLS client private key path")

	f.StringVar(&o.oauthTokenURL, "oauth-token-url", "", "OAuth 2.1 token endpoint URL")
	f.StringVar(&o.oauthClientID, "oauth-client-id", "", "OAuth 2.1 client ID")
	f.StringVar(&o.oauthClientSec, "oauth-client-secret", "", "OAuth client secret or secret://")
	f.StringVar(&o.oauthResource, "oauth-resource", "", "RFC 8707 OAuth resource indicator")
	f.StringArrayVar(&o.oauthScopes, "oauth-scope", nil, "OAuth scope (repeatable)")
	f.StringVar(
		&o.oauthGrantType,
		"oauth-grant-type",
		"",
		"OAuth grant type (client_credentials | token_exchange)",
	)
	f.StringVar(&o.oauthSubjectTok, "oauth-subject-token", "", "OAuth subject token or secret://")
	f.BoolVar(&o.noReload, "no-reload", false, "do not auto-reload running daemon")
}

// applyOAuthFlags updates only the OAuth fields whose flags were explicitly
// changed on cmd, trimming endpoints/identifiers and normalizing grant type.
func applyOAuthFlags(cmd *cobra.Command, u *config.UpstreamConfig, o *upstreamFlagOpts) {
	if !anyOAuthFlagChanged(cmd) {
		return
	}
	if u.OAuth == nil {
		u.OAuth = &config.OAuthConfig{}
	}
	f := cmd.Flags()
	if f.Changed("oauth-token-url") {
		u.OAuth.TokenURL = strings.TrimSpace(o.oauthTokenURL)
	}
	if f.Changed("oauth-client-id") {
		u.OAuth.ClientID = strings.TrimSpace(o.oauthClientID)
	}
	if f.Changed("oauth-client-secret") {
		u.OAuth.ClientSecret = strings.TrimSpace(o.oauthClientSec)
	}
	if f.Changed("oauth-resource") {
		u.OAuth.Resource = strings.TrimSpace(o.oauthResource)
	}
	if f.Changed("oauth-scope") {
		u.OAuth.Scopes = slices.Clone(o.oauthScopes)
	}
	if f.Changed("oauth-grant-type") {
		u.OAuth.GrantType = strings.ToLower(strings.TrimSpace(o.oauthGrantType))
	}
	if f.Changed("oauth-subject-token") {
		u.OAuth.SubjectToken = strings.TrimSpace(o.oauthSubjectTok)
	}
}

// anyOAuthFlagChanged reports whether any OAuth flag was explicitly set on cmd.
func anyOAuthFlagChanged(cmd *cobra.Command) bool {
	for _, name := range []string{
		"oauth-token-url",
		"oauth-client-id",
		"oauth-client-secret",
		"oauth-resource",
		"oauth-scope",
		"oauth-grant-type",
		"oauth-subject-token",
	} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

// parseKVFlags parses repeatable `KEY=VALUE` flags into a map, trimming keys
// while preserving values verbatim.
func parseKVFlags(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, raw := range pairs {
		k, v, ok := strings.Cut(raw, "=")
		trimmedKey := strings.TrimSpace(k)
		if !ok || trimmedKey == "" {
			return nil, fmt.Errorf("invalid KEY=VALUE entry %q", raw)
		}
		out[trimmedKey] = v
	}
	return out, nil
}

// validateUpstreamArgName trims raw and verifies that the upstream name is
// non-empty and does not contain the MCP namespace separator `"__"`.
func validateUpstreamArgName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || strings.Contains(name, "__") {
		return "", fmt.Errorf(
			"invalid upstream name %q: must be non-empty and must not contain \"__\"",
			raw,
		)
	}
	return name, nil
}
