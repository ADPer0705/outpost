package cli

import (
	"fmt"
	"io"
	"text/tabwriter"
)

// ============================================================================
// Output
// ============================================================================

// newTable returns the table writer used by human-readable command output.
func newTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
}

// usage writes the top-level command list to w.
func (a *App) usage(w io.Writer) {
	fmt.Fprintln(w, "outpost - an MCP proxy for home labs")
	fmt.Fprintln(w)
	tw := newTable(w)
	fmt.Fprintln(tw, "COMMAND\tDESCRIPTION")
	for _, cmd := range commands {
		fmt.Fprintf(tw, "%s\t%s\n", cmd.usage, cmd.summary)
	}
	fmt.Fprintln(tw, "outpost version\tprint version information")
	if err := tw.Flush(); err != nil {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Configuration defaults to $XDG_CONFIG_HOME/outpost/config.yaml (or ~/.config/...).")
}
