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
	if err := tw.Flush(); err != nil {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Configuration defaults to $XDG_CONFIG_HOME/outpost/config.yaml (or ~/.config/...).")
}

// ============================================================================
// Help
// ============================================================================

// help implements "outpost help [command]". With no argument it prints the
// top-level command list; with a command name it prints that command's usage.
func (a *App) help(args []string) error {
	fs := newFlagSet("help")
	target, err := parseAtMostOne(fs, args, "outpost help [command]")
	if err != nil {
		return err
	}
	if target == "" {
		a.usage(a.out)
		return nil
	}
	cmd := lookupCommand(target)
	if cmd == nil {
		fmt.Fprintf(a.err, "outpost: unknown command %q\n", target)
		return &exitError{code: 2}
	}
	fmt.Fprintln(a.out, cmd.usage)
	return nil
}
