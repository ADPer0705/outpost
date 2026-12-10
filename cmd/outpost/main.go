package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ADPer0705/outpost/internal/cli"
	"github.com/ADPer0705/outpost/internal/version"
)

// main is the OS entrypoint for the outpost binary. It delegates argument
// parsing and execution to [run] with OS arguments, [version.Version], and
// standard streams, then terminates via [os.Exit].
func main() {
	os.Exit(run(os.Args[1:], version.Version, os.Stdout, os.Stderr))
}

// run executes the root Cobra command from [cli.NewRootCmd] with args, ver,
// stdout, and stderr. It returns 0 on success, exitErr.Code when the error
// wraps [cli.ExitError], or 1 otherwise.
//
// When [cli.GlobalOpts].JSON is set, errors are encoded to stdout as a JSON
// object with an error field (unless the command returned a silent
// [cli.ExitError] after writing its own structured JSON); otherwise errors are
// formatted to stderr with an "error: " prefix. This keeps human terminal
// pipelines readable while giving --json callers machine-parseable errors on
// stdout.
//
// # Concurrency and Preconditions
//
// Callers must pass non-nil [io.Writer] values for stdout and stderr. Because
// [cli.GlobalOpts] is package-level mutable state, run is not safe for
// concurrent in-process calls.
func run(args []string, ver string, stdout, stderr io.Writer) int {
	cmd := cli.NewRootCmd(ver)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.Execute(); err != nil {
		code := 1
		if exitErr, ok := errors.AsType[*cli.ExitError](err); ok {
			code = exitErr.Code
			if exitErr.Silent {
				return code
			}
		}
		if cli.GlobalOpts.JSON {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]string{"error": err.Error()})
		} else {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return code
	}
	return 0
}
