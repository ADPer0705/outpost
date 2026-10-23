// Command outpost is an MCP proxy for home labs.
package main

import (
	"os"

	"github.com/ADPer0705/outpost/internal/cli"
	"github.com/ADPer0705/outpost/internal/sandbox"
)

func main() {
	if handled, code := sandbox.HelperMain(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(cli.New(os.Stdout, os.Stderr).Run(os.Args[1:]))
}
