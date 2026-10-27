// ============================================================================
// File: logs_test.go
// Purpose: Test audit-trail output and flag validation.
// ============================================================================

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// Section: Tail limits
// ============================================================================

// TestLogsLines verifies that --lines prints the requested suffix in order.
func TestLogsLines(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(auditPath, []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Logging.AuditFile = auditPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("saving config: %v", err)
	}

	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"logs", "--config", cfgPath, "--lines", "2"})
	if code != 0 {
		t.Fatalf("logs exit code = %d, stderr = %s", code, errOut.String())
	}
	if got, want := out.String(), "two\nthree\n"; got != want {
		t.Fatalf("logs output = %q, want %q", got, want)
	}
}

// ============================================================================
// Section: Flag validation
// ============================================================================

// TestLogsFollowAndLinesConflict verifies the mutually exclusive flag error.
func TestLogsFollowAndLinesConflict(t *testing.T) {
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"logs", "--follow", "--lines", "2"})
	if code != 2 {
		t.Fatalf("logs exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "cannot be combined") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestLogsFollowMissingFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Logging.AuditFile = filepath.Join(dir, "missing.jsonl")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"logs", "--config", cfgPath, "--follow"})
	if code == 0 {
		t.Fatalf("logs follow missing file succeeded: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "no audit trail yet") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestLogsMissingFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.Default()
	cfg.Logging.AuditFile = filepath.Join(dir, "missing.jsonl")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := New(&out, &errOut).Run([]string{"logs", "--config", cfgPath})
	if code == 0 {
		t.Fatalf("logs missing file succeeded: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "no audit trail yet") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}
