// Package main tests verify the binary entrypoint contract implemented by [run],
// ensuring process exit codes and stdout/stderr stream routing behave reliably
// for both interactive human usage and machine-readable `--json` callers.
package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/cli"
	"github.com/ADPer0705/outpost/internal/version"
)

// TestRunEntrypoint validates the top-level CLI execution contract across four
// core scenarios:
//   - Human-mode success writes formatted output to stdout and exits 0.
//   - JSON-mode success writes valid JSON to stdout and exits 0.
//   - Human-mode errors prefix diagnostics with `error: ` on stderr and exit 1.
//   - JSON-mode errors emit `{"error": "..."}` on stdout (not stderr) and exit 1.
func TestRunEntrypoint(t *testing.T) {
	// runTestCase resets package-level [cli.GlobalOpts] before and after each
	// subtest so persistent flag mutations (such as `--json`) never leak across
	// test cases.
	runCase := func(t *testing.T, args []string) (code int, stdout, stderr string) {
		t.Helper()
		cli.GlobalOpts = cli.Options{}
		t.Cleanup(func() { cli.GlobalOpts = cli.Options{} })

		var outBuf, errBuf bytes.Buffer
		code = run(args, "1.0.0-test", &outBuf, &errBuf)
		return code, outBuf.String(), errBuf.String()
	}

	t.Run("success_version", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"version"})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
		}
		if strings.TrimSpace(stdout) != version.String() {
			t.Fatalf("stdout = %q, want %q", stdout, version.String())
		}
		if stderr != "" {
			t.Fatalf("unexpected stderr: %q", stderr)
		}
	})

	t.Run("success_version_json", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"--json", "version"})
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
		}
		if stderr != "" {
			t.Fatalf("unexpected stderr: %q", stderr)
		}

		var payload map[string]string
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("invalid version JSON %q: %v", stdout, err)
		}
		if payload["version"] != version.Version || payload["commit"] != version.Commit {
			t.Fatalf("version JSON payload = %+v, want version=%q commit=%q", payload, version.Version, version.Commit)
		}
	})

	t.Run("error_text_mode_writes_stderr", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"--config", "/nonexistent/outpost.yaml", "policy", "check", "c", "u", "t"})
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stdout != "" {
			t.Fatalf("unexpected stdout in text error mode: %q", stdout)
		}
		if !strings.HasPrefix(stderr, "error: ") {
			t.Fatalf("stderr = %q, want prefix %q", stderr, "error: ")
		}
	})

	t.Run("error_json_mode_writes_stdout_json", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"--json", "--config", "/nonexistent/outpost.yaml", "policy", "check", "c", "u", "t"})
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stderr != "" {
			t.Fatalf("unexpected stderr in json error mode: %q", stderr)
		}

		var payload map[string]string
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("invalid error JSON %q: %v", stdout, err)
		}
		if payload["error"] == "" {
			t.Fatalf("expected non-empty error field in %+v", payload)
		}
	})

	t.Run("doctor_json_failure_emits_single_json_document", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"--json", "--config", "/nonexistent/outpost.yaml", "doctor"})
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stderr != "" {
			t.Fatalf("unexpected stderr in json mode: %q", stderr)
		}

		var payload struct {
			Healthy bool `json:"healthy"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("expected single JSON document on stdout, got Unmarshal error %v\nraw:\n%s", err, stdout)
		}
		if payload.Healthy {
			t.Fatalf("expected healthy=false, got %+v", payload)
		}
	})
}
