package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

func newReloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "reload",
		Short: "Hot-reload outpost.yaml without restarting active connections",
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.Reload(); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "reloaded"})
			}
			fmt.Println("Configuration reloaded.")
			return nil
		},
	}
}
