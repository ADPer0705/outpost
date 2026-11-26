package cli

import (
	"fmt"
	"os"

	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/spf13/cobra"
)

func newSandboxShimCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "__sandbox-exec",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sandbox.RunShim(args); err != nil {
				fmt.Fprintf(os.Stderr, "outpost sandbox shim: %v\n", err)
				return err
			}
			return nil
		},
	}
}
