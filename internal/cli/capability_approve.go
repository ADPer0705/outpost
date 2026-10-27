package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/capability"
)

// ============================================================================
// 1. Command
// ============================================================================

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

	// Select the requested pending changes.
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

	// Apply selected changes to the trusted baseline.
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
	// Persist the new baseline and any remaining pending changes.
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

// ============================================================================
// 5. Helpers
// ============================================================================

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
