package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/capability"
	"github.com/ADPer0705/outpost/internal/config"
)

func cliToolDefinition(name, description string) json.RawMessage {
	data, _ := json.Marshal(map[string]any{
		"name":        name,
		"description": description,
		"inputSchema": map[string]any{"type": "object"},
	})
	// Encode through the same canonical path the server uses.
	var value any
	_ = json.Unmarshal(data, &value)
	data, _ = json.Marshal(value)
	return data
}

func cliCapabilityItem(t *testing.T, name, description string) capability.Item {
	t.Helper()
	def := cliToolDefinition(name, description)
	hash, err := capability.HashDefinition(def)
	if err != nil {
		t.Fatalf("hashing definition: %v", err)
	}
	return capability.Item{Kind: capability.KindTool, Key: name, Hash: hash, Definition: def}
}

func TestCapabilityCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + "/config.yaml"
	cfg := config.Default()
	cfg.Servers["srv"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("saving config: %v", err)
	}
	capDir, err := capability.DirForConfig(cfgPath)
	if err != nil {
		t.Fatalf("capability dir: %v", err)
	}
	store := capability.NewStore(capDir, "srv")
	echoOld := cliCapabilityItem(t, "echo", "one")
	echoNew := cliCapabilityItem(t, "echo", "two")
	gone := cliCapabilityItem(t, "gone", "old")
	added := cliCapabilityItem(t, "new", "added")
	if err := store.Save(&capability.Manifest{
		Version: capability.ManifestVersion,
		Server:  "srv",
		Items:   []capability.Item{echoOld, gone},
	}); err != nil {
		t.Fatalf("saving baseline: %v", err)
	}
	if err := store.SavePending(&capability.Pending{
		Version: capability.PendingVersion,
		Server:  "srv",
		Changes: []capability.Change{
			{Kind: capability.KindTool, Key: "echo", Change: capability.ChangeChanged, OldHash: echoOld.Hash, NewHash: echoNew.Hash, OldDefinition: echoOld.Definition, Definition: echoNew.Definition},
			{Kind: capability.KindTool, Key: "new", Change: capability.ChangeAdded, NewHash: added.Hash, Definition: added.Definition},
			{Kind: capability.KindTool, Key: "gone", Change: capability.ChangeRemoved, OldHash: gone.Hash, OldDefinition: gone.Definition},
		},
	}); err != nil {
		t.Fatalf("saving pending: %v", err)
	}

	out, stderr, code := runCLI(t, "capability", "status", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("status: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(out, "srv") || !strings.Contains(out, "pending") || !strings.Contains(out, "2") {
		t.Fatalf("status output = %q", out)
	}

	out, stderr, code = runCLI(t, "capability", "list", "srv", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("list: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(out, "echo") || !strings.Contains(out, "gone") || !strings.Contains(out, echoOld.Hash) {
		t.Fatalf("list output = %q", out)
	}
	if strings.Contains(out, "new\t") {
		t.Fatalf("list exposed pending item: %q", out)
	}

	out, stderr, code = runCLI(t, "capability", "diff", "srv", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("diff: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"changed tool \"echo\"", "added tool \"new\"", "removed tool \"gone\"", "one", "two", "added"} {
		if !strings.Contains(out, want) {
			t.Fatalf("diff missing %q:\n%s", want, out)
		}
	}

	out, stderr, code = runCLI(t, "capability", "approve", "srv", "--all", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("approve: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(out, "approved 2") {
		t.Fatalf("approve output = %q", out)
	}
	manifest, err := store.Load()
	if err != nil {
		t.Fatalf("loading approved baseline: %v", err)
	}
	if len(manifest.Items) != 3 {
		t.Fatalf("approved baseline items = %+v", manifest.Items)
	}
	byName := map[string]capability.Item{}
	for _, item := range manifest.Items {
		byName[item.Key] = item
	}
	if byName["echo"].Hash != echoNew.Hash {
		t.Fatalf("echo was not updated: %+v", byName["echo"])
	}
	if _, ok := byName["new"]; !ok {
		t.Fatal("new item was not added")
	}
	if _, ok := byName["gone"]; !ok {
		t.Fatal("removed item was dropped from the baseline")
	}
	pending, err := store.LoadPending()
	if err != nil {
		t.Fatalf("loading remaining pending: %v", err)
	}
	if len(pending.Changes) != 1 || pending.Changes[0].Change != capability.ChangeRemoved {
		t.Fatalf("remaining pending = %+v", pending.Changes)
	}

	// Removed items are never approved away: a second --all is a successful
	// no-op for additions/changes and leaves the removal in the report.
	out, stderr, code = runCLI(t, "capability", "approve", "srv", "--all", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("second approve: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(out, "no additions or changes to approve") {
		t.Fatalf("second approve output = %q", out)
	}
	pending, err = store.LoadPending()
	if err != nil {
		t.Fatalf("loading pending after second approve: %v", err)
	}
	if len(pending.Changes) != 1 || pending.Changes[0].Change != capability.ChangeRemoved {
		t.Fatalf("second approve changed pending = %+v", pending.Changes)
	}
}

func TestCapabilityApproveRequiresSelection(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + "/config.yaml"
	cfg := config.Default()
	cfg.Servers["srv"] = &config.Server{
		Enabled:   true,
		Transport: config.TransportHTTP,
		URL:       "https://example.com/mcp",
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("saving config: %v", err)
	}
	if _, _, code := runCLI(t, "capability", "approve", "srv", "--config", cfgPath); code != 2 {
		t.Fatalf("approve without selection code = %d, want 2", code)
	}
}
