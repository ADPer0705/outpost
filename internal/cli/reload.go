package cli

import (
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// newReloadCmd builds `outpost reload`, rejecting positional arguments
// ([cobra.NoArgs]) and triggering a live configuration and vault reload via
// [control.Client.Reload] (`POST /v1/reload`) over [resolveSocketPath].
//
// Closes the short-lived control client via `defer client.Close()`, outputs
// `{"status": "reloaded"}` when [GlobalOpts].JSON is set or
// `"Configuration reloaded."` otherwise, and returns any connection,
// validation, or write error. Registered in [NewRootCmd].
func newReloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "reload",
		GroupID: "daemon",
		Short:   "Hot-reload outpost.yaml without restarting active connections",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			defer client.Close()

			if err := client.Reload(); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(
					cmd.OutOrStdout(),
					map[string]string{"status": "reloaded"},
				)
			}
			cmd.Println("Configuration reloaded.")
			return nil
		},
	}
}
