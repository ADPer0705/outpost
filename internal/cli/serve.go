package cli

import (
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/daemon"
	"github.com/spf13/cobra"
)

// newServeCmd builds `outpost serve`, rejecting positional arguments
// ([cobra.NoArgs]), constructing the Outpost security gateway via [daemon.New],
// and running [daemon.Daemon.Run] (which handles `SIGINT`/`SIGTERM` graceful
// shutdown and `SIGHUP` reloads) until cancellation or fatal error.
// Registered in [NewRootCmd].
//
// When `--socket`/`-s` was not explicitly provided on the command line, it
// passes `""` to [daemon.New] so `cfg.Server.AdminSocket` takes precedence.
func newServeCmd(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Start the Outpost MCP proxy daemon and control plane",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			socketPath := ""
			if cmd.Flags().Changed("socket") {
				socketPath = config.ExpandPath(strings.TrimSpace(GlobalOpts.SocketPath))
			}
			d, err := daemon.New(version, GlobalOpts.ConfigPath, socketPath, nil)
			if err != nil {
				return err
			}
			d.SetJSONOutput(GlobalOpts.JSON)
			return d.Run(cmd.Context())
		},
	}
}
