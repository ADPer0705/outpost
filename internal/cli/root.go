package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// =============================================================================
// Root command & global options
// =============================================================================

// Options holds the global persistent CLI flag values populated by
// [NewRootCmd] during command parsing.
type Options struct {
	// ConfigPath is the path to outpost.yaml (--config/-c), defaulting to
	// [config.DefaultConfigPath].
	ConfigPath string
	// SocketPath is the control-plane Unix socket path (--socket/-s),
	// initialized to [config.DefaultSocketPath].
	// It overrides cfg.Server.AdminSocket only when --socket/-s is
	// explicitly passed on the command line.
	SocketPath string
	// JSON enables machine-readable JSON output on stdout (--json); checked by
	// subcommands and by cmd/outpost when formatting top-level errors.
	JSON bool
}

// GlobalOpts stores the active [Options] bound to Cobra persistent flags in
// [NewRootCmd] and read by subcommands and cmd/outpost.
//
// Because GlobalOpts is mutable package state, callers and tests invoking
// [NewRootCmd] concurrently are unsupported; tests must not use t.Parallel().
var GlobalOpts Options

// NewRootCmd constructs the root outpost Cobra command with persistent flags
// (--config/-c, --socket/-s, --json), SilenceUsage, SilenceErrors, workflow
// command groups, and all registered subcommands (17 visible commands plus the
// hidden __sandbox-exec shim). Called by cmd/outpost.
func NewRootCmd(version string) *cobra.Command {
	GlobalOpts = Options{}

	root := &cobra.Command{
		Use:           "outpost",
		Short:         "Sandboxed MCP proxy, policy firewall, and secret broker",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// Commands are organized into groups
	root.AddGroup(
		&cobra.Group{ID: "getting-started", Title: "Getting Started:"},
		&cobra.Group{ID: "daemon", Title: "Daemon:"},
		&cobra.Group{ID: "access", Title: "Upstreams & Access:"},
		&cobra.Group{ID: "runtime", Title: "Runtime Security:"},
		&cobra.Group{ID: "config", Title: "Configuration & Models:"},
	)

	// Global persistent flags.
	// Includes config, socket and json as defined in [GlobalOpts].
	flags := root.PersistentFlags()
	flags.StringVarP(
		&GlobalOpts.ConfigPath,
		"config",
		"c",
		config.DefaultConfigPath(),
		"path to outpost.yaml",
	)
	flags.StringVarP(
		&GlobalOpts.SocketPath,
		"socket",
		"s",
		config.DefaultSocketPath(),
		"path to control plane unix socket",
	)
	flags.BoolVar(&GlobalOpts.JSON, "json", false, "output machine-readable JSON")

	root.AddCommand(
		// getting-started
		newInitCmd(),   // initialize after install
		newDoctorCmd(), // verify functionality and security

		// Daemon
		newServeCmd(version), // start daemon & control plane
		newUICmd(version),    // start embedded Web UI on loopback
		newStatusCmd(),       // daemon and upstream status
		newReloadCmd(),       // hot-reload without restarting active conns

		// Upstream and Access
		newUpstreamCmd(),
		newClientCmd(),
		newPolicyCmd(),
		newSecretCmd(),

		// Runtime Security
		newApprovalCmd(),
		newSessionCmd(),
		newTOFUCmd(),
		newAuditCmd(), // inspect or stream audit logs

		// Configuration and Models
		newConfigCmd(),
		newModelCmd(), // list and pull models

		// ungrouped / hidden
		newVersionCmd(), // version command
		newSandboxShimCmd(),
	)

	return root
}

// ExitError signals a non-zero exit code from a subcommand that has already
// written its own output (such as doctor, audit verify, or __sandbox-exec).
//
// In cmd/outpost, returning an error wrapping ExitError exits with Code
// directly and skips top-level error formatting (no "error: ..." on stderr or
// JSON error object on stdout).
type ExitError struct {
	// Code is the process exit code returned by cmd/outpost.
	Code int
	// Err is the optional underlying error. When non-nil, Error() returns
	// Err.Error() and Unwrap() exposes it to errors.Is/errors.As; when nil,
	// Error() falls back to "exit status <Code>".
	Err error
}

// Error returns the wrapped error message, or a formatted exit-status string
// when Err is nil.
func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

// Unwrap returns the underlying error wrapped by e so errors.Is and errors.As
// inspect it cleanly.
func (e *ExitError) Unwrap() error { return e.Err }

// =============================================================================
// CLI helpers
// =============================================================================

// resolveSocketPath determines the control-plane Unix socket path for live
// daemon client commands (status, upstream, reload, audit tail, tofu,
// approvals, approve, deny, session).
//
// Precedence is:
//
//  1. Explicit --socket/-s flag (must be non-empty after expansion).
//  2. server.admin_socket from [config.Load] of [GlobalOpts].ConfigPath.
//  3. [GlobalOpts].SocketPath (expanded) when non-empty.
//  4. [config.DefaultSocketPath].
//
// Missing default config falls through cleanly so commands still work when no
// local config exists, while invalid YAML or explicit --config load errors are
// returned rather than silently targeting the wrong daemon.
func resolveSocketPath(cmd *cobra.Command) (string, error) {
	if cmd != nil && cmd.Flags().Changed("socket") {
		sock := config.ExpandPath(strings.TrimSpace(GlobalOpts.SocketPath))
		if sock == "" {
			return "", errors.New("socket path must not be empty")
		}
		return sock, nil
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

// printJSONTo encodes v as 2-space indented JSON with HTML escaping disabled
// to w, returning any encoding or write error. Used by subcommands via
// cmd.OutOrStdout().
func printJSONTo(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
