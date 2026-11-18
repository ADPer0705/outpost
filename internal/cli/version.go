package cli

import (
	"github.com/ADPer0705/outpost/internal/version"
	"github.com/spf13/cobra"
)

// newVersionCmd implements "outpost version".
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build version",
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Println(version.String())
		},
	}
}
