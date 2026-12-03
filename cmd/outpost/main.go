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

// main is the OS entrypoint for the outpost binary, delegating argument parsing and execution to [run] with standard streams and [version.Version].
func main() {
	os.Exit(run(os.Args[1:], version.Version, os.Stdout, os.Stderr))
}

// run executes the root Cobra command from [cli.NewRootCmd] with args, ver, stdout, and stderr, returning 0 on success, exitErr.Code when the error wraps [cli.ExitError], or 1 otherwise.
//
// When [cli.GlobalOpts].JSON is set, errors are encoded to stdout as `{"error": "..."}` (unless the command returned a silent [cli.ExitError] after writing its own structured JSON); otherwise errors are formatted to stderr as `error: ...`.
// Thus, when a human is running outpost in cli, a pipe would still show the error on the terminal, and an agent running outpost --json will still get the errors through stdout.
func run(args []string, ver string, stdout, stderr io.Writer) int {
	cmd := cli.NewRootCmd(ver)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.Execute(); err != nil {
		code := 1
		var exitErr *cli.ExitError
		if errors.As(err, &exitErr) {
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
