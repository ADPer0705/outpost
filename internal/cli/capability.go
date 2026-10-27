package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/ADPer0705/outpost/internal/capability"
)

// ============================================================================
// Command group
// ============================================================================

var capabilityCommands = []subcommand{
	{
		name:    "status",
		summary: "show capability trust state for one or all servers",
		usage:   "outpost capability status [SERVER] [--config FILE]",
		run:     (*App).capabilityStatus,
	},
	{
		name:    "list",
		aliases: []string{"ls"},
		summary: "list trusted capability definitions",
		usage:   "outpost capability list <server> [--config FILE]",
		run:     (*App).capabilityList,
	},
	{
		name:    "diff",
		summary: "show pending capability changes",
		usage:   "outpost capability diff <server> [--config FILE]",
		run:     (*App).capabilityDiff,
	},
	{
		name:    "approve",
		summary: "approve pending capability additions and changes",
		usage:   "outpost capability approve <server> (--all | --item KIND:KEY ...) [--config FILE]",
		run:     (*App).capabilityApprove,
	},
}

// capability dispatches the "outpost capability" subcommands.
func (a *App) capability(args []string) error {
	return a.runSubcommands("capability", args, capabilityCommands)
}

// ============================================================================
// Shared helpers
// ============================================================================

type capabilitySummary struct {
	server      string
	baseline    int
	pending     int
	removed     int
	status      string
	err         error
	hasBaseline bool
}

func capabilitySummaryFor(configPath, server string) capabilitySummary {
	summary := capabilitySummary{server: server, status: "new"}
	dir, err := capability.DirForConfig(configPath)
	if err != nil {
		summary.status = "error"
		summary.err = err
		return summary
	}
	store := capability.NewStore(dir, server)
	manifest, err := store.Load()
	switch {
	case err == nil:
		summary.hasBaseline = true
		summary.baseline = len(manifest.Items)
		summary.status = "trusted"
	case errors.Is(err, capability.ErrNoBaseline):
		summary.status = "new"
	default:
		summary.status = "error"
		summary.err = err
	}
	pending, pendingErr := store.LoadPending()
	switch {
	case pendingErr == nil:
		summary.pending = countCapabilityChanges(pending.Changes, capability.ChangeAdded)
		summary.pending += countCapabilityChanges(pending.Changes, capability.ChangeChanged)
		summary.removed = countCapabilityChanges(pending.Changes, capability.ChangeRemoved)
		if summary.pending > 0 && summary.status == "trusted" {
			summary.status = "pending"
		}
	case errors.Is(pendingErr, capability.ErrNoPending):
	default:
		summary.status = "error"
		summary.err = pendingErr
	}
	return summary
}

func countCapabilityChanges(changes []capability.Change, kind string) int {
	n := 0
	for _, change := range changes {
		if change.Change == kind {
			n++
		}
	}
	return n
}

func printCapabilitySummary(a *App, summaries []capabilitySummary) error {
	w := newTable(a.out)
	fmt.Fprintln(w, "SERVER\tBASELINE\tPENDING\tREMOVED\tSTATUS\tERROR")
	for _, summary := range summaries {
		baseline := fmt.Sprintf("%d", summary.baseline)
		if !summary.hasBaseline {
			baseline = "-"
		}
		errText := ""
		if summary.err != nil {
			errText = safeDisplay(summary.err.Error())
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n",
			safeDisplay(summary.server), baseline, summary.pending, summary.removed,
			summary.status, errText)
	}
	return w.Flush()
}

func loadCapabilityStore(configPath, server string) (*capability.Store, error) {
	dir, err := capability.DirForConfig(configPath)
	if err != nil {
		return nil, err
	}
	return capability.NewStore(dir, server), nil
}

// safeDisplay escapes terminal control and bidirectional formatting characters
// from upstream-controlled or error text while preserving ordinary text.
func safeDisplay(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r) || r == '\u202a' || r == '\u202b' || r == '\u202c' ||
			r == '\u202d' || r == '\u202e' || r == '\u2066' || r == '\u2067' ||
			r == '\u2068' || r == '\u2069':
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func prettyDefinition(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "-"
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return safeDisplay(string(raw))
	}
	text := safeDisplay(out.String())
	const limit = 8 << 10
	if len(text) > limit {
		text = text[:limit] + "\n... (truncated)"
	}
	return text
}

// ============================================================================
// Subcommands
// ============================================================================

func (a *App) capabilityStatus(args []string) error {
	fs := newFlagSet("capability status")
	var common commonFlags
	common.register(fs)
	server, err := parseAtMostOne(fs, args, "outpost capability status [SERVER] [--config FILE]")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	names := cfg.ServerNames()
	if server != "" {
		if _, ok := cfg.Servers[server]; !ok {
			return fmt.Errorf("unknown server %q", server)
		}
		names = []string{server}
	}
	summaries := make([]capabilitySummary, 0, len(names))
	for _, name := range names {
		summaries = append(summaries, capabilitySummaryFor(resolved, name))
	}
	return printCapabilitySummary(a, summaries)
}

func (a *App) capabilityList(args []string) error {
	fs := newFlagSet("capability list")
	var common commonFlags
	common.register(fs)
	server, err := parseOne(fs, args, "server", "outpost capability list <server> [--config FILE]")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	if _, ok := cfg.Servers[server]; !ok {
		return fmt.Errorf("unknown server %q", server)
	}
	store, err := loadCapabilityStore(resolved, server)
	if err != nil {
		return err
	}
	manifest, err := store.Load()
	if errors.Is(err, capability.ErrNoBaseline) {
		return fmt.Errorf("no trusted capability baseline for server %q yet; start Outpost to perform initial discovery or approve pending items", server)
	}
	if err != nil {
		return err
	}
	w := newTable(a.out)
	fmt.Fprintln(w, "KIND\tKEY\tHASH")
	for _, item := range manifest.Items {
		fmt.Fprintf(w, "%s\t%s\t%s\n", item.Kind, safeDisplay(item.Key), item.Hash)
	}
	return w.Flush()
}

func (a *App) capabilityDiff(args []string) error {
	fs := newFlagSet("capability diff")
	var common commonFlags
	common.register(fs)
	server, err := parseOne(fs, args, "server", "outpost capability diff <server> [--config FILE]")
	if err != nil {
		return err
	}
	cfg, resolved, err := common.load(false)
	if err != nil {
		return err
	}
	if _, ok := cfg.Servers[server]; !ok {
		return fmt.Errorf("unknown server %q", server)
	}
	store, err := loadCapabilityStore(resolved, server)
	if err != nil {
		return err
	}
	pending, err := store.LoadPending()
	if errors.Is(err, capability.ErrNoPending) {
		fmt.Fprintf(a.out, "no pending capability changes for server %q\n", server)
		return nil
	}
	if err != nil {
		return err
	}
	if len(pending.Changes) == 0 {
		fmt.Fprintf(a.out, "no pending capability changes for server %q\n", server)
		return nil
	}
	for _, change := range pending.Changes {
		fmt.Fprintf(a.out, "%s %s %q\n", change.Change, change.Kind, safeDisplay(change.Key))
		switch change.Change {
		case capability.ChangeAdded:
			fmt.Fprintf(a.out, "  new hash: %s\n", change.NewHash)
			fmt.Fprintf(a.out, "  definition:\n%s\n", prettyDefinition(change.Definition))
		case capability.ChangeChanged:
			fmt.Fprintf(a.out, "  old hash: %s\n", change.OldHash)
			fmt.Fprintf(a.out, "  new hash: %s\n", change.NewHash)
			fmt.Fprintf(a.out, "  old definition:\n%s\n", prettyDefinition(change.OldDefinition))
			fmt.Fprintf(a.out, "  new definition:\n%s\n", prettyDefinition(change.Definition))
		case capability.ChangeRemoved:
			fmt.Fprintf(a.out, "  old hash: %s\n", change.OldHash)
			fmt.Fprintf(a.out, "  old definition:\n%s\n", prettyDefinition(change.OldDefinition))
		}
	}
	return nil
}
