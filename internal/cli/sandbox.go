package cli

import (
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/spf13/cobra"
)

// newSandboxShimCmd builds the hidden `outpost __sandbox-exec` command
// (`Hidden: true`, `DisableFlagParsing: true`, `SilenceUsage: true`) invoked
// inside Bubblewrap containers as `/.outpost-exec` by `internal/sandbox`. It
// forwards raw arguments directly to [sandbox.RunShim] to apply rlimits,
// Landlock VFS rules, and the UDS egress bridge before `exec`, writing any
// failure to `cmd.ErrOrStderr()` and returning a silent [ExitError] so the
// top-level entrypoint exits 1 without duplicate output. Registered in
// [NewRootCmd].
func newSandboxShimCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "__sandbox-exec",
		Hidden:             true,
		DisableFlagParsing: true,
		SilenceUsage:       true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sandbox.RunShim(args); err != nil {
				cmd.PrintErrf("outpost sandbox shim: %v\n", err)
				return &ExitError{Code: 1, Err: err, Silent: true}
			}
			return nil
		},
	}
}
