// Outpost is an MCP proxy for home labs.
package main

import (
	"fmt"
	"os"

	"github.com/ADPer0705/outpost/internal/cli"
	"github.com/ADPer0705/outpost/internal/version"
)

func main() {
	cmd := cli.NewRootCmd(version.Version)
	if err := cmd.Execute(); err != nil {
		if cli.GlobalOpts.JSON {
			_ = cli.PrintJSON(map[string]string{"error": err.Error()})
		} else {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(1)
	}
}
