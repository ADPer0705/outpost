package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// Options holds the global persistent CLI flag values populated by
// [NewRootCmd] during command parsing.
type Options struct {
	// ConfigPath is the path to outpost.yaml (--config/-c), defaulting to
	// defaultConfigPath(). Consumers expand ~ prefixes via config.ExpandPath.
	ConfigPath string
	// SocketPath is the control-plane Unix socket path (--socket/-s),
	// initialized to [config.DefaultSocketPath]. It overrides cfg.Server.AdminSocket
	// only when --socket/-s is explicitly passed on the command line.
	SocketPath string
	// JSON enables machine-readable JSON output on stdout (--json); checked by
	// subcommands and by cmd/outpost when formatting top-level errors.
	JSON bool
}

// GlobalOpts stores the active [Options] bound to Cobra persistent flags in
// [NewRootCmd] and read by subcommands and `cmd/outpost`.
//
// Because GlobalOpts is mutable package state, callers and tests invoking
// [NewRootCmd] concurrently are unsupported; tests must not use `t.Parallel()`.
var GlobalOpts Options

// defaultConfigPath resolves the default `outpost.yaml` location under
// `os.UserConfigDir()/outpost/outpost.yaml`, falling back to `"outpost.yaml"`
// if the user config directory cannot be determined. Used by [NewRootCmd].
func defaultConfigPath() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "outpost.yaml"
	}
	return filepath.Join(cfgDir, "outpost", "outpost.yaml")
}

// resolveSocketPath determines the control-plane Unix socket path for live
// daemon client commands (`status`, `upstream`, `reload`, `audit tail`, `tofu`,
// `approvals`, `approve`, `deny`, `session`).
//
// Precedence is:
// -- explicit `--socket`/`-s` flag (`cmd.Flags().Changed("socket")`, expanded)
// -- `server.admin_socket` from [config.Load] of [GlobalOpts].ConfigPath
// -- [GlobalOpts].SocketPath (expanded)
// -- [config.DefaultSocketPath].
// Missing default config falls through cleanly so commands still work when no
// local config exists, while invalid YAML or explicit `--config` load errors
// are returned rather than silently targeting the wrong daemon.
func resolveSocketPath(cmd *cobra.Command) (string, error) {
	if cmd != nil && cmd.Flags().Changed("socket") {
		return config.ExpandPath(strings.TrimSpace(GlobalOpts.SocketPath)), nil
	}
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err == nil {
		if sock := config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket)); sock != "" {
			return sock, nil
		}
	} else if (cmd != nil && cmd.Flags().Changed("config")) || !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("load config %s: %w", GlobalOpts.ConfigPath, err)
	}
	if sock := config.ExpandPath(strings.TrimSpace(GlobalOpts.SocketPath)); sock != "" {
		return sock, nil
	}
	return config.DefaultSocketPath(), nil
}

// NewRootCmd constructs the root `outpost` Cobra command with persistent
// flags (`--config`/`-c`, `--socket`/`-s`, `--json`), `SilenceUsage`,
// `SilenceErrors`, and all 20 registered subcommands (19 user commands plus the
// hidden `__sandbox-exec` shim). Called by `cmd/outpost`.
func NewRootCmd(version string) *cobra.Command {
	GlobalOpts = Options{}

	root := &cobra.Command{
		Use:           "outpost",
		Short:         "Sandboxed MCP proxy, policy firewall, and secret broker",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVarP(&GlobalOpts.ConfigPath, "config", "c", defaultConfigPath(), "path to outpost.yaml")
	root.PersistentFlags().StringVarP(&GlobalOpts.SocketPath, "socket", "s", config.DefaultSocketPath(), "path to control plane unix socket")
	root.PersistentFlags().BoolVar(&GlobalOpts.JSON, "json", false, "output machine-readable JSON")

	root.AddCommand(
		// Print build version
		newVersionCmd(),

		// Initialize Outpost config, audit & secrets
		newInitCmd(),

		// Verify sandboxing, namespaces, permissions & config
		newDoctorCmd(),

		// Static security audit of outpost.yaml and optional mcp.json
		newPreflightCmd(),

		// Hot-reload outpost.yaml without restarting active connections
		newReloadCmd(),

		// Start the Outpost MCP proxy daemon and control plane
		newServeCmd(version),

		// Show live daemon and upstream status
		newStatusCmd(),

		// Manage running MCP upstream servers
		newUpstreamCmd(),

		// Manage encrypted secrets in the Outpost vault
		newSecretCmd(),

		// Manage MCP client credentials and policy bindings
		newClientCmd(),

		// Inspect and simulate access control policies
		newPolicyCmd(),

		// Inspect and manage TOFU tool pins and rug-pull quarantines
		newTOFUCmd(),

		// HITL requests management
		newApprovalsCmd(),
		newApproveCmd(),
		newDenyCmd(),
		newTOTPCmd(),

		// Inspect and manage per-session risk FSM and taint states
		newSessionCmd(),

		// Manage pinned ONNX prompt-injection detector models
		newModelsCmd(),

		// Inspect, stream, & cryptographically verify MCP exec audit events
		newAuditCmd(),
		newSandboxShimCmd(),
	)

	return root
}

// --- Shared CLI helpers ---

// ExitError signals a non-zero process exit code from a subcommand. When
// Silent is true, the caller already rendered structured output (such as a
// `--json` report) and top-level entrypoint formatting should be skipped.
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

// printJSONTo encodes v as 2-space indented JSON with HTML escaping disabled to
// w, returning any encoding or write error. Used by subcommands via
// `cmd.OutOrStdout()`.
func printJSONTo(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// defaultDataDir returns the data directory for Outpost.
// As per current version specifications, a Linux environment is assumed.
//
// Resolution priority:
//   - $XDG_DATA_HOME/outpost (when XDG_DATA_HOME is an absolute path)
//   - [os.UserHomeDir]/.local/share/outpost
func defaultDataDir() (string, error) {
	if xdgData := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdgData) {
		return filepath.Join(xdgData, "outpost"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "outpost"), nil
}
