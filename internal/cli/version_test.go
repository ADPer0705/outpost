package cli

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/version"
)

// === Version Command Tests ===================================================

func TestVersionSubcommand(t *testing.T) {
	origVer, origCommit := version.Version, version.Commit
	t.Cleanup(func() {
		version.Version = origVer
		version.Commit = origCommit
	})

	// 1. Default/unknown commit formats version alone in text mode.
	version.Version = "2.1.0-dev"
	version.Commit = "unknown"
	out, _, err := runCLI(t, "", "version")
	if err != nil || strings.TrimSpace(out) != "2.1.0-dev" {
		t.Fatalf("version unknown commit text: out=%q err=%v", out, err)
	}

	// 2. Non-empty commit formats "<version> (<commit>)" and appears in JSON.
	version.Commit = "abc1234"
	out, _, err = runCLI(t, "", "version")
	if err != nil || strings.TrimSpace(out) != "2.1.0-dev (abc1234)" {
		t.Fatalf("version with commit text: out=%q err=%v", out, err)
	}

	jsonOut, _, err := runCLI(t, "", "--json", "version")
	if err != nil {
		t.Fatalf("version --json failed: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("unmarshal version JSON: %v", err)
	}
	if payload["version"] != "2.1.0-dev" || payload["commit"] != "abc1234" {
		t.Fatalf("unexpected version JSON payload: %+v", payload)
	}

	// 3. Rejects unexpected positional arguments.
	if _, _, err := runCLI(t, "", "version", "extra"); err == nil {
		t.Fatalf("expected error for unexpected positional argument")
	}

	// 4. Propagates stdout write errors in text and --json modes.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "text", args: []string{"version"}},
		{name: "json", args: []string{"--json", "version"}},
	} {
		t.Run("write_error/"+tc.name, func(t *testing.T) {
			t.Cleanup(func() { GlobalOpts = Options{} })
			cmd := NewRootCmd("test")
			cmd.SetOut(failingWriter{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err == nil {
				t.Fatalf("expected stdout write error for %s", tc.name)
			}
		})
	}
}
