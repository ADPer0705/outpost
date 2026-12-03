package cli

import (
	"errors"
	"os/exec"

	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/spf13/cobra"
)

// newSandboxShimCmd builds the hidden `outpost __sandbox-exec` command
// (`Hidden: true`, `DisableFlagParsing: true`, `SilenceUsage: true`) invoked
// inside Bubblewrap containers as `/.outpost-exec` by `internal/sandbox`. It
// forwards raw arguments directly to [sandbox.RunShim] to apply rlimits,
// Landlock VFS rules, and the UDS egress bridge before `exec`. Wrapped
// `*exec.ExitError` child failures propagate their exit code (clamped to
// `>= 1`) via a silent [ExitError] without writing to stderr, while other shim
// errors are written to `cmd.ErrOrStderr()` and return a silent [ExitError]
// with exit code `1`. Registered in [NewRootCmd].
func newSandboxShimCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "__sandbox-exec",
		Hidden:             true,
		DisableFlagParsing: true,
		SilenceUsage:       true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sandbox.RunShim(args); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					code := exitErr.ExitCode()
					if code < 1 {
						code = 1
					}
					return &ExitError{Code: code, Err: err, Silent: true}
				}
				cmd.PrintErrf("outpost sandbox shim: %v\n", err)
				return &ExitError{Code: 1, Err: err, Silent: true}
			}
			return nil
		},
	}
}
