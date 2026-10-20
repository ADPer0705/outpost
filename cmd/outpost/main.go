// Command outpost is an MCP proxy for home labs.
package main

import (
	"os"

	"github.com/ADPer0705/outpost/internal/cli"
)

func main() {
	os.Exit(cli.New(os.Stdout, os.Stderr).Run(os.Args[1:]))
}
