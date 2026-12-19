package cli

import (
	"github.com/spf13/cobra"
)

// newReloadCmd builds `outpost reload`, rejecting positional arguments
// ([cobra.NoArgs]) and triggering a live configuration and vault reload via
// [admin.Service.ReloadDaemon] (`POST /v1/reload`) over [resolveSocketPath].
//
// Outputs `{"status": "reloaded"}` when [GlobalOpts].JSON is set or
// `"Configuration reloaded."` otherwise, and returns any connection,
// validation, or write error. Registered in [NewRootCmd].
func newReloadCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "reload",
		GroupID: "daemon",
		Short:   "Hot-reload outpost.yaml without restarting active connections",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newAdminServiceWithSocket(cmd, true)
			if err != nil {
				return err
			}
			if err := svc.ReloadDaemon(); err != nil {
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
