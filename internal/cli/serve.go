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
	return &cobra.Command{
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
			d, err := daemon.New(version, GlobalOpts.ConfigPath, socketPath, nil)
			if err != nil {
				return err
			}
			d.SetOutput(cmd.OutOrStdout(), cmd.ErrOrStderr())
			d.SetJSONOutput(GlobalOpts.JSON)
			return d.Run(cmd.Context())
		},
	}
}
