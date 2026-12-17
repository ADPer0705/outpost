package cli

import (
	"errors"
	"os/exec"
	"syscall"

	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/spf13/cobra"
)

// runSandboxShim executes the in-sandbox shim entrypoint; overridden in unit
// tests to verify argument passthrough and child exit-code propagation.
var runSandboxShim = sandbox.RunShim

// newSandboxShimCmd builds the hidden `outpost __sandbox-exec` command
// (`Hidden: true`, `DisableFlagParsing: true`, `SilenceUsage: true`) invoked
// inside Bubblewrap containers as `/.outpost-exec` by `internal/sandbox`. It
// forwards raw arguments directly to [sandbox.RunShim] to apply rlimits,
// Landlock VFS rules, and the UDS egress bridge before `exec`.
//
// Wrapped `*exec.ExitError` child failures propagate their exit status (or
// POSIX `128+signal` for signal-terminated children, falling back to `1`) via
// [ExitError] without writing to stderr. Other shim errors are written to
// `cmd.ErrOrStderr()` and return an [ExitError] with exit code `1` so
// `cmd/outpost` never emits extra stdout/JSON error output. Registered in
// [NewRootCmd].
func newSandboxShimCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "__sandbox-exec",
		Hidden:             true,
		DisableFlagParsing: true,
		SilenceUsage:       true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := runSandboxShim(args); err != nil {
				if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
					return &ExitError{Code: shimExitCode(exitErr), Err: err}
				}
				cmd.PrintErrf("outpost sandbox shim: %v\n", err)
				return &ExitError{Code: 1, Err: err}
			}
			return nil
		},
	}
}

// shimExitCode maps a child *exec.ExitError to a non-zero process exit code,
// preserving POSIX 128+signal codes for signal-terminated children and falling
// back to 1 when no positive exit status is available.
func shimExitCode(exitErr *exec.ExitError) int {
	if exitErr == nil || exitErr.ProcessState == nil {
		return 1
	}
	if code := exitErr.ExitCode(); code >= 1 {
		return code
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		if sig := int(ws.Signal()); sig > 0 {
			return 128 + sig
		}
	}
	return 1
}
