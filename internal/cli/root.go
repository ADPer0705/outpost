package cli

import (
	"encoding/json"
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
	// initialized to defaultSocketPath(). It overrides cfg.Server.AdminSocket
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

// defaultSocketPath resolves the default control-plane Unix domain socket path
// as `$XDG_RUNTIME_DIR/outpost/admin.sock` when `XDG_RUNTIME_DIR` is set, or
// `filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d.sock", os.Getuid()))`
// otherwise. Used by [NewRootCmd], [resolveSocketPath], and `outpost init`.
func defaultSocketPath() string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(runtimeDir, "outpost", "admin.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d.sock", os.Getuid()))
}

// resolveSocketPath determines the control-plane Unix socket path for live
// daemon client commands (`status`, `upstream`, `reload`, `audit tail`, `tofu`,
// `approvals`, `approve`, `deny`, `session`).
//
// Precedence is:
// -- explicit `--socket`/`-s` flag (`cmd.Flags().Changed("socket")`)
// -- `server.admin_socket` from best-effort [config.Load] of [GlobalOpts].ConfigPath
// -- [GlobalOpts].SocketPath
// -- [defaultSocketPath].
// Config load errors fall through silently so control commands still work
// against a default-socket daemon when no local config is present.
func resolveSocketPath(cmd *cobra.Command) string {
	if cmd != nil && cmd.Flags().Changed("socket") {
		return GlobalOpts.SocketPath
	}
	if cfg, err := config.Load(GlobalOpts.ConfigPath); err == nil {
		if sock := config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket)); sock != "" {
			return sock
		}
	}
	if GlobalOpts.SocketPath != "" {
		return GlobalOpts.SocketPath
	}
	return defaultSocketPath()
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
	root.PersistentFlags().StringVarP(&GlobalOpts.SocketPath, "socket", "s", defaultSocketPath(), "path to control plane unix socket")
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

		newStatusCmd(),
		newUpstreamCmd(),
		newSecretCmd(),
		newClientCmd(),
		newPolicyCmd(),
		newTOFUCmd(),
		newApprovalsCmd(),
		newApproveCmd(),
		newDenyCmd(),
		newTOTPCmd(),
		newSessionCmd(),
		newModelsCmd(),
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
// `cmd.OutOrStdout()` and by [PrintJSON].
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
