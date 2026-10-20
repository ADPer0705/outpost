// ============================================================================
// File: flags_test.go
// Purpose: Test the custom flag parser and shared value parsers.
// ============================================================================

package cli

import (
	"errors"
	"reflect"
	"testing"
)

// ============================================================================
// Section: Positional parsing
// ============================================================================

// TestParseOne verifies flag/positional interleaving and its error cases.
func TestParseOne(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    string
		wantErr bool
	}{
		{name: "positional first", args: []string{"tool", "--arg", "a=1"}, want: "tool"},
		{name: "positional last", args: []string{"--arg", "a=1", "tool"}, want: "tool"},
		{name: "positional between flags", args: []string{"--arg", "a=1", "tool", "--arg", "b=2"}, want: "tool"},
		{name: "equals value", args: []string{"--arg=a=1", "tool"}, want: "tool"},
		{name: "terminator", args: []string{"--", "tool"}, want: "tool"},
		{name: "missing", args: nil, wantErr: true},
		{name: "extra positional", args: []string{"tool", "extra"}, wantErr: true},
		{name: "unknown flag", args: []string{"--nope"}, wantErr: true},
		{name: "missing value", args: []string{"tool", "--arg"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := newFlagSet("test")
			var args stringList
			fs.Var(&args, "arg", "test argument")
			got, err := parseOne(fs, tt.args, "tool", "outpost test <tool>")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseOne(%v) = %q, want error", tt.args, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseOne(%v): %v", tt.args, err)
			}
			if got != tt.want {
				t.Fatalf("parseOne(%v) = %q, want %q", tt.args, got, tt.want)
			}
		})
	}
}

// TestParseFlagsRejectsPositional verifies commands that take no positional.
func TestParseFlagsRejectsPositional(t *testing.T) {
	fs := newFlagSet("test")
	if err := parseFlags(fs, []string{"stray"}, "outpost test"); err == nil {
		t.Fatal("parseFlags accepted a positional argument")
	}
}

// ============================================================================
// Section: Flag parsing
// ============================================================================

// TestParseBoolsAndRepeats verifies booleans and repeated string flags.
func TestParseBoolsAndRepeats(t *testing.T) {
	fs := newFlagSet("test")
	follow := fs.Bool("follow", false, "follow output")
	var args stringList
	fs.Var(&args, "arg", "test argument")
	if err := parseFlags(fs, []string{"--follow", "--arg", "a=1", "--arg=b=2"}, "outpost test"); err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if !*follow {
		t.Error("follow flag not set")
	}
	if want := []string{"a=1", "b=2"}; !reflect.DeepEqual([]string(args), want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
}

// ============================================================================
// Section: Help handling
// ============================================================================

// TestParseHelp verifies that help flags produce a helpError.
func TestParseHelp(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		fs := newFlagSet("test")
		_, err := parseOne(fs, []string{arg}, "tool", "outpost test <tool>")
		var help *helpError
		if !errors.As(err, &help) {
			t.Fatalf("parseOne(%q) error = %v, want helpError", arg, err)
		}
		if help.usage != "outpost test <tool>" {
			t.Fatalf("help usage = %q", help.usage)
		}
	}
}

// TestParseHelpIsNotMistakenForAFlagValue verifies help detection respects
// the flag's need for a value.
func TestParseHelpIsNotMistakenForAFlagValue(t *testing.T) {
	fs := newFlagSet("test")
	var args stringList
	fs.Var(&args, "arg", "test argument")
	if err := parseFlags(fs, []string{"--arg", "-h"}, "outpost test"); err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if want := []string{"-h"}; !reflect.DeepEqual([]string(args), want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
}

// ============================================================================
// Section: KEY=VALUE parsing
// ============================================================================

// TestParseStringMap verifies splitting at the first equals sign.
func TestParseStringMap(t *testing.T) {
	got, err := parseStringMap([]string{"A=1", "B=x=y"})
	if err != nil {
		t.Fatalf("parseStringMap: %v", err)
	}
	want := map[string]string{"A": "1", "B": "x=y"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseStringMap = %v, want %v", got, want)
	}
	if _, err := parseStringMap([]string{"missing"}); err == nil {
		t.Fatal("parseStringMap accepted a malformed entry")
	}
}

// ============================================================================
// Section: Error classification
// ============================================================================

// TestParseOneReturnsUsageErrors verifies flag errors are classified as usage
// errors for the root command's exit-code handling.
func TestParseOneReturnsUsageErrors(t *testing.T) {
	fs := newFlagSet("test")
	_, err := parseOne(fs, []string{"--nope"}, "tool", "outpost test <tool>")
	if err == nil {
		t.Fatal("expected an error")
	}
	if _, ok := errors.AsType[*usageError](err); !ok {
		t.Fatalf("flag error was not classified as a usage error: %v", err)
	}
}
