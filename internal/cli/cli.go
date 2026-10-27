package cli

import (
	"errors"
	"fmt"
	"io"
)

// ============================================================================
// 1. Application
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
// 2. Command model
// ============================================================================

// command describes a top-level CLI command.
type command struct {
	name    string                     // canonical invocation name, e.g. "serve"
	aliases []string                   // additional accepted names, e.g. "--version"
	summary string                     // one-line description for help
	usage   string                     // full usage line shown by "help <command>"
	run     func(*App, []string) error // command implementation
}

// commands is the top-level command registry, in help-output order. It is
// populated by init because "help" lists and looks up the registry and is
// itself a command, which would otherwise form an initialization cycle.
var commands []command

// commandIndex maps every canonical name and alias to its command.
var commandIndex = map[string]*command{}

func init() {
	commands = []command{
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
		{
			name:    "help",
			aliases: []string{"-h", "--help"},
			summary: "show help for a command",
			usage:   "outpost help [command]",
			run:     (*App).help,
		},
		{
			name:    "version",
			aliases: []string{"-v", "--version"},
			summary: "print version information",
			usage:   "outpost version",
			run:     (*App).version,
		},
	}
	for i := range commands {
		cmd := &commands[i]
		commandIndex[cmd.name] = cmd
		for _, alias := range cmd.aliases {
			commandIndex[alias] = cmd
		}
	}
}

// ============================================================================
// 3. Dispatch
// ============================================================================

// Run executes the CLI and returns a process exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		a.usage(a.err)
		return 2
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
	if exit, ok := errors.AsType[*exitError](err); ok {
		return exit.code
	}
	if _, ok := errors.AsType[*usageError](err); ok {
		fmt.Fprintf(a.err, "outpost: %v\n", err)
		fmt.Fprintf(a.err, "run %q for usage\n", "outpost "+cmd.name+" --help")
		return 2
	}
	fmt.Fprintf(a.err, "outpost: %v\n", err)
	return 1
}

// lookupCommand returns the registered command whose name or alias matches.
func lookupCommand(name string) *command {
	return commandIndex[name]
}
