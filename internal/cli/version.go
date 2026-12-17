package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/version"
	"github.com/spf13/cobra"
)

// === Commands ================================================================

// newVersionCmd builds `outpost version`, reporting [version.String] in human
// mode or `{"version": ..., "commit": ...}` when [GlobalOpts].JSON is true.
// Registered in [NewRootCmd].
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"version": version.Version,
					"commit":  version.Commit,
				})
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version.String())
			return err
		},
	}
}
