package cli

import (
	"bytes"
	"strings"
	"testing"
)

// ============================================================================
// Help
// ============================================================================

// TestRunHelp verifies every supported top-level help spelling and that the
// registry lists the built-in commands.
func TestRunHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		var out, errOut bytes.Buffer
		code := New(&out, &errOut).Run(args)
		if code != 0 {
			t.Fatalf("Run(%v) = %d, want 0", args, code)
		}
		for _, want := range []string{"COMMAND", "outpost help [command]", "outpost version"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("Run(%v) output missing %q: %q", args, want, out.String())
			}
		}
	}
}

// TestRunHelpCommand verifies "help <command>" and its unknown-command error.
func TestRunHelpCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := New(&out, &errOut).Run([]string{"help", "serve"}); code != 0 {
		t.Fatalf("Run(help serve) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "outpost serve") {
		t.Fatalf("stdout = %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := New(&out, &errOut).Run([]string{"help", "nope"}); code != 2 {
		t.Fatalf("Run(help nope) = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "unknown command") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

// ============================================================================
// Version
// ============================================================================

// TestRunVersion verifies every supported version spelling.
func TestRunVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		var out, errOut bytes.Buffer
		if code := New(&out, &errOut).Run(args); code != 0 {
			t.Fatalf("Run(%v) = %d, want 0", args, code)
		}
		if strings.TrimSpace(out.String()) == "" {
			t.Fatalf("Run(%v) printed nothing", args)
		}
	}
}

// TestRunVersionRejectsArgs verifies that version takes no arguments.
func TestRunVersionRejectsArgs(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := New(&out, &errOut).Run([]string{"version", "extra"}); code != 2 {
		t.Fatalf("Run(version extra) = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "unexpected argument") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

// ============================================================================
// Dispatch errors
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
// Command help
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
