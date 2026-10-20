// ============================================================================
// File: cli_test.go
// Purpose: Test top-level dispatch, help, and exit-code behavior.
// ============================================================================

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// ============================================================================
// Section: Help and version
// ============================================================================

// TestRunHelp verifies every supported top-level help spelling.
func TestRunHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		var out, errOut bytes.Buffer
		code := New(&out, &errOut).Run(args)
		if code != 0 {
			t.Fatalf("Run(%v) = %d, want 0", args, code)
		}
		if !strings.Contains(out.String(), "Usage:") && !strings.Contains(out.String(), "COMMAND") {
			t.Fatalf("Run(%v) output = %q", args, out.String())
		}
	}
}

// TestRunVersion verifies that the version command succeeds and prints output.
func TestRunVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"version"})
	if code != 0 {
		t.Fatalf("Run(version) = %d, want 0", code)
	}
	if strings.TrimSpace(out.String()) == "" {
		t.Fatal("version printed nothing")
	}
}

// ============================================================================
// Section: Dispatch errors
// ============================================================================

// TestRunUnknownCommand verifies the exit code and diagnostic for a bad name.
func TestRunUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"nope"})
	if code != 2 {
		t.Fatalf("Run(nope) = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "unknown command") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

// TestRunUsageError verifies that missing positionals are usage errors.
func TestRunUsageError(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"agent", "add"})
	if code != 2 {
		t.Fatalf("Run(agent add) = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "missing agent name") {
		t.Fatalf("stderr = %q", errOut.String())
	}
	if !strings.Contains(errOut.String(), "for usage") {
		t.Fatalf("stderr lacks usage hint: %q", errOut.String())
	}
}

// TestRunInvalidFlag verifies that an undefined flag is a usage error.
func TestRunInvalidFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"status", "--nope"})
	if code != 2 {
		t.Fatalf("Run(status --nope) = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "flag provided but not defined") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

// ============================================================================
// Section: Command help
// ============================================================================

// TestRunCommandHelp verifies command help includes usage and flag defaults.
func TestRunCommandHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"status", "--help"})
	if code != 0 {
		t.Fatalf("Run(status --help) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "outpost status [--config FILE] [--endpoint URL]") {
		t.Fatalf("stdout = %q", out.String())
	}
	if !strings.Contains(out.String(), "-config") || !strings.Contains(out.String(), "-endpoint") {
		t.Fatalf("flag descriptions missing from help: %q", out.String())
	}
}

// TestRunSubcommandHelp verifies group help and nested command help.
func TestRunSubcommandHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"server", "--help"})
	if code != 0 {
		t.Fatalf("Run(server --help) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "add") || !strings.Contains(out.String(), "disable") {
		t.Fatalf("stdout = %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = New(&out, &errOut).Run([]string{"server", "add", "--help"})
	if code != 0 {
		t.Fatalf("Run(server add --help) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "outpost server add [flags] <name>") {
		t.Fatalf("stdout = %q", out.String())
	}
}
