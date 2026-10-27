package cli

import (
	"fmt"
	"io"
	"slices"
)

// ============================================================================
// Subcommand model
// ============================================================================

// subcommand describes a command nested under a top-level command.
type subcommand struct {
	name    string                     // invocation name, e.g. "add"
	aliases []string                   // additional accepted names, e.g. "ls"
	summary string                     // one-line description for help
	usage   string                     // full usage line shown by --help
	run     func(*App, []string) error // subcommand implementation
}

// runSubcommands dispatches args to one of subs, or prints the subcommand list.
func (a *App) runSubcommands(parent string, args []string, subs []subcommand) error {
	if len(args) == 0 {
		a.printSubcommands(parent, subs, a.err)
		return usageErrorf("%s: missing subcommand", parent)
	}
	switch args[0] {
	case "help", "--help", "-h":
		a.printSubcommands(parent, subs, a.out)
		return nil
	}
	for _, sub := range subs {
		if sub.name == args[0] || slices.Contains(sub.aliases, args[0]) {
			return sub.run(a, args[1:])
		}
	}
	return usageErrorf("%s: unknown subcommand %q", parent, args[0])
}

// printSubcommands writes a table of subcommands to w.
func (a *App) printSubcommands(parent string, subs []subcommand, w io.Writer) {
	fmt.Fprintf(w, "Usage: outpost %s <command> [flags]\n\n", parent)
	tw := newTable(w)
	fmt.Fprintln(tw, "COMMAND\tDESCRIPTION")
	for _, sub := range subs {
		fmt.Fprintf(tw, "%s\t%s\n", sub.name, sub.summary)
	}
	_ = tw.Flush()
}
