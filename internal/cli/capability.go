// ============================================================================
// File: capability.go
// Purpose: Implement the "outpost capability" command group.
// ============================================================================

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/ADPer0705/outpost/internal/capability"
)

// ============================================================================
// Section: Command group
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
// Section: Shared helpers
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
	if _, err := fmt.Fprintln(w, "SERVER\tBASELINE\tPENDING\tREMOVED\tSTATUS\tERROR"); err != nil {
		return err
	}
	for _, summary := range summaries {
		baseline := fmt.Sprintf("%d", summary.baseline)
		if !summary.hasBaseline {
			baseline = "-"
		}
		errText := ""
		if summary.err != nil {
			errText = safeDisplay(summary.err.Error())
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n",
			safeDisplay(summary.server), baseline, summary.pending, summary.removed,
			summary.status, errText); err != nil {
			return err
		}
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
// Section: Subcommands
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
	if _, err := fmt.Fprintln(w, "KIND\tKEY\tHASH"); err != nil {
		return err
	}
	for _, item := range manifest.Items {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\n", item.Kind, safeDisplay(item.Key), item.Hash); err != nil {
			return err
		}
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

func (a *App) capabilityApprove(args []string) error {
	fs := newFlagSet("capability approve")
	var common commonFlags
	common.register(fs)
	all := fs.Bool("all", false, "approve every pending addition and change")
	var items stringList
	fs.Var(&items, "item", "approve one KIND:KEY change (repeatable)")
	server, err := parseOne(fs, args, "server", "outpost capability approve <server> (--all | --item KIND:KEY ...) [--config FILE]")
	if err != nil {
		return err
	}
	if *all == (len(items) > 0) {
		return usageErrorf("capability approve: supply exactly one of --all or --item")
	}
	cfg, resolved, err := common.load(true)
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
		return fmt.Errorf("no pending capability changes for server %q", server)
	}
	if err != nil {
		return err
	}
	baseline, err := store.Load()
	if errors.Is(err, capability.ErrNoBaseline) {
		baseline = &capability.Manifest{Version: capability.ManifestVersion, Server: server}
	} else if err != nil {
		return err
	}

	selected := make(map[string]bool, len(items))
	for _, spec := range items {
		kind, key, ok := strings.Cut(spec, ":")
		if !ok || kind == "" || key == "" {
			return usageErrorf("capability approve: --item must be KIND:KEY, got %q", spec)
		}
		if !validCapabilityKind(kind) {
			return usageErrorf("capability approve: unknown capability kind %q", kind)
		}
		selected[capability.ItemID(kind, key)] = true
	}

	approved := 0
	remaining := make([]capability.Change, 0, len(pending.Changes))
	for _, change := range pending.Changes {
		if change.Change == capability.ChangeRemoved {
			// Removed items stay in the baseline deliberately. Approving a
			// removal would let remove-and-readd reset trust.
			remaining = append(remaining, change)
			continue
		}
		id := capability.ItemID(change.Kind, change.Key)
		if !*all && !selected[id] {
			remaining = append(remaining, change)
			continue
		}
		// Recompute from the definition we are about to persist, rather than
		// trusting the hash supplied by the pending report.
		hash, err := capability.HashDefinition(change.Definition)
		if err != nil {
			return fmt.Errorf("capability %s %q: invalid pending definition: %w", change.Kind, safeDisplay(change.Key), err)
		}
		if hash != change.NewHash {
			return fmt.Errorf("capability %s %q: pending report is stale or corrupted; refresh the server and retry", change.Kind, safeDisplay(change.Key))
		}
		upsertCapabilityItem(baseline, capability.Item{
			Kind:       change.Kind,
			Key:        change.Key,
			Hash:       hash,
			Definition: append(json.RawMessage(nil), change.Definition...),
		})
		approved++
	}
	if approved == 0 {
		if *all && len(pending.Changes) > 0 && countCapabilityChanges(pending.Changes, capability.ChangeAdded) == 0 &&
			countCapabilityChanges(pending.Changes, capability.ChangeChanged) == 0 {
			fmt.Fprintf(a.out, "no additions or changes to approve for server %q\n", server)
			fmt.Fprintf(a.out, "%d removed capability item(s) remain in the trusted baseline\n", len(pending.Changes))
			return nil
		}
		return fmt.Errorf("no approvable capability changes selected for server %q", server)
	}
	if len(selected) > 0 {
		found := 0
		for _, change := range pending.Changes {
			if change.Change == capability.ChangeRemoved {
				continue
			}
			if selected[capability.ItemID(change.Kind, change.Key)] {
				found++
			}
		}
		if found != len(selected) {
			return fmt.Errorf("one or more --item selections do not name a pending addition or change")
		}
	}
	baseline.UpdatedAt = time.Now().UTC()
	if err := store.Save(baseline); err != nil {
		return err
	}
	if len(remaining) == 0 {
		if err := store.RemovePending(); err != nil {
			return err
		}
	} else {
		pending.Changes = remaining
		pending.ObservedAt = time.Now().UTC()
		if err := store.SavePending(pending); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.out, "approved %d capability change(s) for server %q\n", approved, server)
	if len(remaining) > 0 {
		fmt.Fprintf(a.out, "%d pending change(s) remain (removed items remain in the trusted baseline)\n", len(remaining))
	}
	fmt.Fprintln(a.out, "the running server will use the new baseline on its next refresh or restart")
	return nil
}

func validCapabilityKind(kind string) bool {
	switch kind {
	case capability.KindTool, capability.KindPrompt, capability.KindResource,
		capability.KindTemplate, capability.KindServer:
		return true
	default:
		return false
	}
}

func upsertCapabilityItem(manifest *capability.Manifest, item capability.Item) {
	id := capability.ItemID(item.Kind, item.Key)
	for i := range manifest.Items {
		if capability.ItemID(manifest.Items[i].Kind, manifest.Items[i].Key) == id {
			manifest.Items[i] = item
			return
		}
	}
	manifest.Items = append(manifest.Items, item)
	sort.Slice(manifest.Items, func(i, j int) bool {
		if manifest.Items[i].Kind != manifest.Items[j].Kind {
			return manifest.Items[i].Kind < manifest.Items[j].Kind
		}
		return manifest.Items[i].Key < manifest.Items[j].Key
	})
}
