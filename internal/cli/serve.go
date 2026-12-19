package cli

import (
	"errors"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/daemon"
	"github.com/spf13/cobra"
)

// newServeCmd builds `outpost serve`, rejecting positional arguments
// ([cobra.NoArgs]), constructing the Outpost security gateway via [daemon.New],
// wiring Cobra stdout/stderr and JSON lifecycle output, and running
// [daemon.Daemon.Run] until cancellation or fatal error. Registered in
// [NewRootCmd].
//
// When `--socket`/`-s` was not passed, `""` is forwarded to [daemon.New] so
// `cfg.Server.AdminSocket` takes precedence; an explicitly empty `--socket`
// returns an error instead of falling back silently.
func newServeCmd(version string) *cobra.Command {
	var (
		uiEnabled bool
		uiListen  string
	)

	cmd := &cobra.Command{
		Use:     "serve",
		GroupID: "daemon",
		Short:   "Start the Outpost MCP proxy daemon and control plane",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			socketPath := ""
			if cmd.Flags().Changed("socket") {
				socketPath = config.ExpandPath(strings.TrimSpace(GlobalOpts.SocketPath))
				if socketPath == "" {
					return errors.New("socket path must not be empty")
				}
			}
			if cmd.Flags().Changed("ui-listen") && strings.TrimSpace(uiListen) == "" {
				return errors.New("ui-listen address must not be empty")
			}

			d, err := daemon.New(version, GlobalOpts.ConfigPath, socketPath, nil)
			if err != nil {
				return err
			}
			if uiEnabled || strings.TrimSpace(uiListen) != "" {
				if err := d.EnableUI(uiListen); err != nil {
					_ = d.Close()
					return err
				}
			}
			d.SetOutput(cmd.OutOrStdout(), cmd.ErrOrStderr())
			d.SetJSONOutput(GlobalOpts.JSON)
			return d.Run(cmd.Context())
		},
	}

	cmd.Flags().BoolVar(
		&uiEnabled,
		"ui",
		false,
		"start embedded Web UI on loopback",
	)
	cmd.Flags().StringVar(
		&uiListen,
		"ui-listen",
		"",
		"loopback listen address for embedded Web UI (implies --ui)",
	)
	return cmd
}
