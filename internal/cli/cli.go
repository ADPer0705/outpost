// ============================================================================
// File: cli.go
// Purpose: Define the CLI application, command model, and top-level dispatch.
// ============================================================================

// Package cli implements Outpost's command-line interface.
//
// The package is organized around [App], which owns the command's output
// streams, and a registry of top-level commands. Each command file registers
// its command in [commands] and implements a method on [App]. Commands use the
// standard library flag package through the helpers in flags.go, and write
// through App so their output can be captured in tests.
//
// Exit codes are:
//
//	0  success, including an explicit help request
//	1  runtime or configuration failure
//	2  invalid command-line invocation
package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"text/tabwriter"

	"github.com/ADPer0705/outpost/internal/version"
)

// ============================================================================
// Section: Application
// ============================================================================

// App is a CLI invocation bound to its output streams. Keeping the streams on
// the app makes command behavior testable without replacing global state.
type App struct {
	out io.Writer // normal command output
	err io.Writer // diagnostics and usage errors
}

// New returns an App that writes normal output to out and diagnostics to err.
func New(out, err io.Writer) *App {
	return &App{out: out, err: err}
}

// ============================================================================
// Section: Command model
// ============================================================================

// command describes a top-level CLI command.
type command struct {
	name    string                     // invocation name, e.g. "serve"
	summary string                     // one-line description for help
	usage   string                     // full usage line shown by "help <command>"
	run     func(*App, []string) error // command implementation
}

// commands is the top-level command registry, in help-output order.
var commands = []command{
	{
		name:    "serve",
		summary: "run the proxy",
		usage:   "outpost serve [--config FILE] [--http ADDR] [--stdio]",
		run:     (*App).serve,
	},
	{
		name:    "server",
		summary: "manage upstream servers",
		usage:   "outpost server add|list|remove|enable|disable",
		run:     (*App).server,
	},
	{
		name:    "sandbox",
		summary: "verify stdio sandbox prerequisites",
		usage:   "outpost sandbox check [--json]",
		run:     (*App).sandbox,
	},
	{
		name:    "agent",
		summary: "manage agent identities",
		usage:   "outpost agent add|list|rotate|remove",
		run:     (*App).agent,
	},
	{
		name:    "credential",
		summary: "declare upstream credential sources",
		usage:   "outpost credential add|list|remove",
		run:     (*App).credential,
	},
	{
		name:    "auth",
		summary: "manage upstream OAuth logins",
		usage:   "outpost auth login|status|logout",
		run:     (*App).auth,
	},
	{
		name:    "capability",
		summary: "review and approve upstream capability changes",
		usage:   "outpost capability status|list|diff|approve",
		run:     (*App).capability,
	},
	{
		name:    "status",
		summary: "show upstream health",
		usage:   "outpost status [--config FILE] [--endpoint URL]",
		run:     (*App).status,
	},
	{
		name:    "logs",
		summary: "print the audit trail",
		usage:   "outpost logs [--config FILE] [--follow] [--lines N]",
		run:     (*App).logs,
	},
	{
		name:    "models",
		summary: "manage local model artifacts",
		usage:   "outpost models pull [MODEL] [--variant VARIANT] [--force]",
		run:     (*App).models,
	},
}

// ============================================================================
// Section: Top-level dispatch
// ============================================================================

// Run executes the CLI and returns a process exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		a.usage(a.err)
		return 2
	}

	switch args[0] {
	case "version", "--version", "-v":
		if _, err := fmt.Fprintln(a.out, version.String()); err != nil {
			return 1
		}
		return 0
	case "help", "--help", "-h":
		return a.help(args[1:])
	}

	cmd := lookupCommand(args[0])
	if cmd == nil {
		fmt.Fprintf(a.err, "outpost: unknown command %q\n\n", args[0])
		a.usage(a.err)
		return 2
	}

	err := cmd.run(a, args[1:])
	if err == nil {
		return 0
	}
	if help, ok := errors.AsType[*helpError](err); ok {
		fmt.Fprintln(a.out, help.usage)
		if help.flags != nil {
			fmt.Fprintln(a.out)
			help.flags.SetOutput(a.out)
			help.flags.PrintDefaults()
		}
		return 0
	}
	if _, ok := errors.AsType[*usageError](err); ok {
		fmt.Fprintf(a.err, "outpost: %v\n", err)
		fmt.Fprintf(a.err, "run %q for usage\n", "outpost "+cmd.name+" --help")
		return 2
	}
	fmt.Fprintf(a.err, "outpost: %v\n", err)
	return 1
}

// help handles "outpost help" and "outpost help <command>".
func (a *App) help(args []string) int {
	if len(args) == 0 {
		a.usage(a.out)
		return 0
	}
	cmd := lookupCommand(args[0])
	if cmd == nil {
		fmt.Fprintf(a.err, "outpost: unknown command %q\n", args[0])
		return 2
	}
	fmt.Fprintln(a.out, cmd.usage)
	return 0
}

// lookupCommand returns the registered command named name, or nil.
func lookupCommand(name string) *command {
	for i := range commands {
		if commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

// ============================================================================
// Section: Subcommand dispatch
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

// ============================================================================
// Section: Output helpers
// ============================================================================

// newTable returns the table writer used by human-readable command output.
func newTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
}

// ============================================================================
// Section: Usage rendering
// ============================================================================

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
