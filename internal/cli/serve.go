package cli

import (
	"github.com/ADPer0705/outpost/internal/daemon"
	"github.com/spf13/cobra"
)

func newServeCmd(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Start the Outpost MCP proxy daemon and control plane",
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := daemon.New(version, GlobalOpts.ConfigPath, GlobalOpts.SocketPath, nil)
			if err != nil {
				return err
			}
			return d.Run(cmd.Context())
		},
	}
}
