package capability

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type currentEntry struct {
	item         Item
	tool         *mcp.Tool
	prompt       *mcp.Prompt
	resource     *mcp.Resource
	template     *mcp.ResourceTemplate
	instructions string
}

func (e currentEntry) id() string {
	return ItemID(e.item.Kind, e.item.Key)
}

// Evaluate compares the current raw inventory with the server's baseline and
// returns the items that may be exposed. It never mutates the input definitions.
func (m *Manager) Evaluate(server string, inv Inventory) Result {
	if m == nil {
		return Result{State: State{
			Server: server,
			Status: StatusError,
			Error:  "capability manager is not configured",
		}}
	}
	result := Result{State: State{Server: server, Mode: m.mode, Status: StatusOK}}

	current, kindErrors := canonicalInventory(inv)
	incomplete := make(map[string]bool, len(inv.Incomplete)+len(kindErrors))
	errorParts := make([]string, 0, len(inv.Incomplete)+len(kindErrors))
	for kind, err := range inv.Incomplete {
		if err == "" {
			continue
		}
		incomplete[kind] = true
		errorParts = append(errorParts, fmt.Sprintf("%s discovery incomplete", kind))
	}
	for kind := range kindErrors {
		incomplete[kind] = true
		errorParts = append(errorParts, fmt.Sprintf("%s definitions unusable", kind))
	}
	hadError := false
	if len(errorParts) > 0 {
		sort.Strings(errorParts)
		result.State.Status = StatusError
		result.State.Error = strings.Join(errorParts, "; ")
		hadError = true
	}
	current = filterIncomplete(current, incomplete)

	store := NewStore(m.dir, server)
	baseline, err := store.Load()
	if errors.Is(err, ErrNoBaseline) {
		if m.hasSeen(server) {
			result.State.Status = StatusError
			result.State.Error = "capability baseline disappeared while running"
			return m.enforceOrObserve(result, nil, nil)
		}
		if m.initial == InitialManual && len(current) > 0 {
			changes := addedChanges(current)
			result.Changes = changes
			result.State.Pending = len(changes)
			if !hadError {
				result.State.Status = StatusPending
				if m.mode == ModeObserve {
					result.State.Status = StatusObserve
				}
			}
			if err := m.writePending(store, server, changes, &result); err != nil {
				result.State.Status = StatusError
				result.State.Error = err.Error()
				hadError = true
			}
			return m.enforceOrObserve(result, current, nil)
		}
		// TOFU, or a manual baseline with nothing to approve. An empty
		// baseline is useful: it records that first use happened and makes
		// later additions pending rather than silently trusted.
		manifest := &Manifest{
			Version:   ManifestVersion,
			Server:    server,
			UpdatedAt: m.now().UTC(),
			Items:     itemsFromEntries(current),
		}
		if err := store.Save(manifest); err != nil {
			result.State.Status = StatusError
			result.State.Error = fmt.Sprintf("creating capability baseline: %v", err)
			return m.enforceOrObserve(result, nil, nil)
		}
		m.markSeen(server)
		if !hadError {
			result.State.Status = StatusOK
			if m.mode == ModeObserve {
				result.State.Status = StatusObserve
			}
		}
		return m.enforceOrObserve(result, current, entryMap(current))
	}
	if err != nil {
		m.markSeen(server)
		result.State.Status = StatusError
		result.State.Error = err.Error()
		return m.enforceOrObserve(result, nil, nil)
	}
	m.markSeen(server)

	baselineItems := make(map[string]Item, len(baseline.Items))
	for _, item := range baseline.Items {
		baselineItems[ItemID(item.Kind, item.Key)] = item
	}
	currentItems := make(map[string]currentEntry, len(current))
	for _, entry := range current {
		currentItems[entry.id()] = entry
	}

	trusted := make(map[string]currentEntry, len(current))
	changes := make([]Change, 0)
	for id, entry := range currentItems {
		base, ok := baselineItems[id]
		if !ok {
			changes = append(changes, Change{
				Kind:       entry.item.Kind,
				Key:        entry.item.Key,
				Change:     ChangeAdded,
				NewHash:    entry.item.Hash,
				Definition: cloneRaw(entry.item.Definition),
			})
			continue
		}
		if base.Hash == entry.item.Hash {
			trusted[id] = entry
			continue
		}
		changes = append(changes, Change{
			Kind:          entry.item.Kind,
			Key:           entry.item.Key,
			Change:        ChangeChanged,
			OldHash:       base.Hash,
			NewHash:       entry.item.Hash,
			OldDefinition: cloneRaw(base.Definition),
			Definition:    cloneRaw(entry.item.Definition),
		})
	}

	for id, base := range baselineItems {
		if _, ok := currentItems[id]; ok {
			continue
		}
		if incomplete[base.Kind] {
			// The list that would prove removal failed. Keep the baseline
			// untouched and do not report a removal.
			continue
		}
		changes = append(changes, Change{
			Kind:          base.Kind,
			Key:           base.Key,
			Change:        ChangeRemoved,
			OldHash:       base.Hash,
			OldDefinition: cloneRaw(base.Definition),
		})
	}
	sortChanges(changes)

	result.Changes = changes
	result.State.Pending = countPending(changes)
	result.State.Removed = countRemoved(changes)
	if !hadError {
		if result.State.Pending > 0 {
			result.State.Status = StatusPending
		}
		if m.mode == ModeObserve {
			result.State.Status = StatusObserve
		}
	}
	if err := m.writePending(store, server, changes, &result); err != nil {
		result.State.Status = StatusError
		result.State.Error = err.Error()
	}
	return m.enforceOrObserve(result, current, trusted)
}

func (m *Manager) enforceOrObserve(result Result, current []currentEntry, trusted map[string]currentEntry) Result {
	switch m.mode {
	case ModeObserve:
		result.Inventory = inventoryFromEntries(current)
	case ModeEnforce:
		entries := make([]currentEntry, 0, len(trusted))
		for _, entry := range trusted {
			entries = append(entries, entry)
		}
		result.Inventory = inventoryFromEntries(entries)
	default:
		result.Inventory = inventoryFromEntries(nil)
	}
	return result
}

func (m *Manager) hasSeen(server string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen[server]
}

func (m *Manager) markSeen(server string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen[server] = true
}

func (m *Manager) writePending(store *Store, server string, changes []Change, result *Result) error {
	if len(changes) == 0 {
		return store.RemovePending()
	}
	pending := &Pending{
		Version:    PendingVersion,
		Server:     server,
		ObservedAt: m.now().UTC(),
		Changes:    changes,
	}
	if err := store.SavePending(pending); err != nil {
		return fmt.Errorf("writing pending capability report: %w", err)
	}
	return nil
}

func canonicalInventory(inv Inventory) ([]currentEntry, map[string]string) {
	kindErrors := map[string]string{}
	entries := make([]currentEntry, 0, len(inv.Tools)+len(inv.Prompts)+len(inv.Resources)+len(inv.Templates)+1)
	seen := map[string]bool{}

	add := func(kind, key string, definition []byte, entry currentEntry) bool {
		if key == "" {
			kindErrors[kind] = "empty identity"
			return false
		}
		if len(definition) == 0 {
			kindErrors[kind] = "empty definition"
			return false
		}
		hash, err := HashDefinition(definition)
		if err != nil {
			kindErrors[kind] = "unencodable definition"
			return false
		}
		item := Item{Kind: kind, Key: key, Hash: hash, Definition: definition}
		id := ItemID(kind, key)
		if seen[id] {
			kindErrors[kind] = "duplicate identity"
			return false
		}
		seen[id] = true
		entry.item = item
		entries = append(entries, entry)
		return true
	}

	for _, tool := range inv.Tools {
		if tool == nil {
			continue
		}
		definition, err := canonicalTool(tool)
		if err != nil {
			kindErrors[KindTool] = "unencodable definition"
			continue
		}
		add(KindTool, tool.Name, definition, currentEntry{tool: tool})
	}
	for _, prompt := range inv.Prompts {
		if prompt == nil {
			continue
		}
		definition, err := canonicalPrompt(prompt)
		if err != nil {
			kindErrors[KindPrompt] = "unencodable definition"
			continue
		}
		add(KindPrompt, prompt.Name, definition, currentEntry{prompt: prompt})
	}
	for _, resource := range inv.Resources {
		if resource == nil {
			continue
		}
		definition, err := canonicalResource(resource)
		if err != nil {
			kindErrors[KindResource] = "unencodable definition"
			continue
		}
		add(KindResource, resource.URI, definition, currentEntry{resource: resource})
	}
	for _, template := range inv.Templates {
		if template == nil {
			continue
		}
		definition, err := canonicalTemplate(template)
		if err != nil {
			kindErrors[KindTemplate] = "unencodable definition"
			continue
		}
		add(KindTemplate, template.URITemplate, definition, currentEntry{template: template})
	}
	if inv.Instructions != "" {
		definition, err := canonicalInstructions(inv.Instructions)
		if err != nil {
			kindErrors[KindServer] = "unencodable definition"
		} else {
			add(KindServer, ServerInstructionsKey, definition, currentEntry{instructions: inv.Instructions})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].item.Kind != entries[j].item.Kind {
			return kindOrder(entries[i].item.Kind) < kindOrder(entries[j].item.Kind)
		}
		return entries[i].item.Key < entries[j].item.Key
	})
	return entries, kindErrors
}

func filterIncomplete(entries []currentEntry, incomplete map[string]bool) []currentEntry {
	out := entries[:0]
	for _, entry := range entries {
		if incomplete[entry.item.Kind] {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func entryMap(entries []currentEntry) map[string]currentEntry {
	out := make(map[string]currentEntry, len(entries))
	for _, entry := range entries {
		out[entry.id()] = entry
	}
	return out
}

func itemsFromEntries(entries []currentEntry) []Item {
	items := make([]Item, 0, len(entries))
	for _, entry := range entries {
		items = append(items, entry.item)
	}
	sortItems(items)
	return items
}

func inventoryFromEntries(entries []currentEntry) Inventory {
	var inv Inventory
	for _, entry := range entries {
		switch entry.item.Kind {
		case KindTool:
			if entry.tool != nil {
				inv.Tools = append(inv.Tools, entry.tool)
			}
		case KindPrompt:
			if entry.prompt != nil {
				inv.Prompts = append(inv.Prompts, entry.prompt)
			}
		case KindResource:
			if entry.resource != nil {
				inv.Resources = append(inv.Resources, entry.resource)
			}
		case KindTemplate:
			if entry.template != nil {
				inv.Templates = append(inv.Templates, entry.template)
			}
		case KindServer:
			inv.Instructions = entry.instructions
		}
	}
	return inv
}

func addedChanges(entries []currentEntry) []Change {
	changes := make([]Change, 0, len(entries))
	for _, entry := range entries {
		changes = append(changes, Change{
			Kind:       entry.item.Kind,
			Key:        entry.item.Key,
			Change:     ChangeAdded,
			NewHash:    entry.item.Hash,
			Definition: cloneRaw(entry.item.Definition),
		})
	}
	sortChanges(changes)
	return changes
}

func countPending(changes []Change) int {
	n := 0
	for _, change := range changes {
		if change.Change == ChangeAdded || change.Change == ChangeChanged {
			n++
		}
	}
	return n
}

func countRemoved(changes []Change) int {
	n := 0
	for _, change := range changes {
		if change.Change == ChangeRemoved {
			n++
		}
	}
	return n
}

func cloneRaw(data json.RawMessage) json.RawMessage {
	return append(json.RawMessage(nil), data...)
}
