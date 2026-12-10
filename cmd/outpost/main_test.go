// These tests verify the binary entrypoint contract implemented by [run] and
// the compiled outpost process boundary (exit codes, stream routing,
// --help/--version, and SIGINT/SIGTERM graceful shutdown).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/cli"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/version"
)

const (
	testBinVersion = "1.0.0-main-test"
	testBinCommit  = "main123"
)

var compiledBinPath string

// TestMain delegates to [runMainTests] so deferred temporary-directory cleanup
// runs before [os.Exit].
func TestMain(m *testing.M) {
	os.Exit(runMainTests(m))
}

func runMainTests(m *testing.M) int {
	flag.Parse()
	if testing.Short() {
		return m.Run()
	}

	tmpDir, err := os.MkdirTemp("", "outpost-main-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	compiledBinPath = filepath.Join(tmpDir, "outpost")
	const verPkg = "github.com/ADPer0705/outpost/internal/version"
	ldflags := fmt.Sprintf(
		"-X %s.Version=%s -X %s.Commit=%s",
		verPkg, testBinVersion, verPkg, testBinCommit,
	)
	build := exec.Command("go", "build", "-ldflags", ldflags, "-o", compiledBinPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build outpost binary: %v\n%s\n", err, out)
		return 1
	}

	return m.Run()
}

// TestRunEntrypoint validates the in-process CLI execution contract across
// human and machine-readable modes:
//
//   - Human-mode success writes formatted output to stdout and exits 0.
//   - JSON-mode success writes valid JSON to stdout and exits 0.
//   - The --version flag formats the version argument passed to [run].
//   - Human-mode errors prefix diagnostics with "error: " on stderr and exit 1.
//   - JSON-mode errors emit {"error": "..."} on stdout (not stderr) and exit 1.
//
// Subtests run sequentially because [run] mutates package-level
// [cli.GlobalOpts].
func TestRunEntrypoint(t *testing.T) {
	// Reset package-level [cli.GlobalOpts] before and after each subtest so
	// persistent flag mutations (such as --json) never leak across cases.
	runCase := func(t *testing.T, args []string) (code int, stdout, stderr string) {
		t.Helper()
		cli.GlobalOpts = cli.Options{}
		t.Cleanup(func() { cli.GlobalOpts = cli.Options{} })

		var outBuf, errBuf bytes.Buffer
		code = run(args, "1.0.0-test", &outBuf, &errBuf)
		return code, outBuf.String(), errBuf.String()
	}

	missingCfg := filepath.Join(t.TempDir(), "missing.yaml")

	t.Run("success_version", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"version"})
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if strings.TrimSpace(stdout) != version.String() {
			t.Errorf("stdout = %q, want %q", stdout, version.String())
		}
		if stderr != "" {
			t.Errorf("unexpected stderr: %q", stderr)
		}
	})

	t.Run("success_version_flag", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"--version"})
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stdout, "outpost version 1.0.0-test") {
			t.Errorf("stdout = %q, want version %q", stdout, "1.0.0-test")
		}
		if stderr != "" {
			t.Errorf("unexpected stderr: %q", stderr)
		}
	})

	t.Run("success_version_json", func(t *testing.T) {
		code, stdout, stderr := runCase(t, []string{"--json", "version"})
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if stderr != "" {
			t.Errorf("unexpected stderr: %q", stderr)
		}

		var payload map[string]string
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("invalid version JSON %q: %v", stdout, err)
		}
		if payload["version"] != version.Version || payload["commit"] != version.Commit {
			t.Errorf(
				"version JSON = %+v, want version=%q commit=%q",
				payload, version.Version, version.Commit,
			)
		}
	})

	t.Run("error_text_mode_writes_stderr", func(t *testing.T) {
		args := []string{"--config", missingCfg, "policy", "check", "c", "u", "t"}
		code, stdout, stderr := runCase(t, args)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if stdout != "" {
			t.Errorf("unexpected stdout in text error mode: %q", stdout)
		}
		if !strings.HasPrefix(stderr, "error: ") {
			t.Errorf("stderr = %q, want prefix %q", stderr, "error: ")
		}
	})

	t.Run("error_json_mode_writes_stdout_json", func(t *testing.T) {
		args := []string{"--json", "--config", missingCfg, "policy", "check", "c", "u", "t"}
		code, stdout, stderr := runCase(t, args)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if stderr != "" {
			t.Errorf("unexpected stderr in json error mode: %q", stderr)
		}

		var payload map[string]string
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("invalid error JSON %q: %v", stdout, err)
		}
		if payload["error"] == "" {
			t.Errorf("expected non-empty error field in %+v", payload)
		}
	})

	t.Run("doctor_json_failure_emits_single_json_document", func(t *testing.T) {
		args := []string{"--json", "--config", missingCfg, "doctor"}
		code, stdout, stderr := runCase(t, args)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if stderr != "" {
			t.Errorf("unexpected stderr in json mode: %q", stderr)
		}

		var payload struct {
			Healthy bool `json:"healthy"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("expected single JSON doc on stdout: %v\nraw:\n%s", err, stdout)
		}
		if payload.Healthy {
			t.Errorf("expected healthy=false, got %+v", payload)
		}
	})
}

func isolatedEnv(home, runtimeDir string) []string {
	if runtimeDir == "" {
		runtimeDir = filepath.Join(home, "rt")
	}
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_DATA_HOME=" + filepath.Join(home, ".local", "share"),
		"XDG_CACHE_HOME=" + filepath.Join(home, ".cache"),
		"XDG_RUNTIME_DIR=" + runtimeDir,
	}
}

func runCompiledBinary(
	t *testing.T,
	env []string,
	args ...string,
) (code int, stdout, stderr string) {
	t.Helper()
	if len(env) == 0 {
		env = isolatedEnv(t.TempDir(), "")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, compiledBinPath, args...)
	cmd.Env = env

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	if err := cmd.Run(); err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			return exitErr.ExitCode(), outBuf.String(), errBuf.String()
		}
		t.Fatalf("exec outpost %v: %v (stderr=%s)", args, err, errBuf.String())
	}
	return 0, outBuf.String(), errBuf.String()
}

// TestBinaryProcessContract verifies the compiled outpost binary at the OS
// process boundary, checking --help/--version output, exit codes (0 vs 1), and
// stdout/stderr stream separation. Skipped under -short.
func TestBinaryProcessContract(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping compiled binary process test in -short mode")
	}
	t.Parallel()

	missingCfg := filepath.Join(t.TempDir(), "missing.yaml")

	tests := []struct {
		name           string
		args           []string
		wantCode       int
		wantOutSubstrs []string
		wantOutEmpty   bool
		wantOutJSON    bool
		wantErrPrefix  string
		wantErrEmpty   bool
	}{
		{
			name:           "help_flag_exits_0_on_stdout",
			args:           []string{"--help"},
			wantCode:       0,
			wantOutSubstrs: []string{"Usage:", "outpost"},
			wantErrEmpty:   true,
		},
		{
			name:           "version_flag_exits_0_on_stdout",
			args:           []string{"--version"},
			wantCode:       0,
			wantOutSubstrs: []string{"outpost version " + testBinVersion},
			wantErrEmpty:   true,
		},
		{
			name:          "unknown_command_exits_1_on_stderr",
			args:          []string{"no-such-subcommand"},
			wantCode:      1,
			wantOutEmpty:  true,
			wantErrPrefix: "error: ",
		},
		{
			name:         "json_error_exits_1_on_stdout",
			args:         []string{"--json", "--config", missingCfg, "doctor"},
			wantCode:     1,
			wantOutJSON:  true,
			wantErrEmpty: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := runCompiledBinary(t, nil, tc.args...)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d (stderr=%q)", code, tc.wantCode, stderr)
			}
			if tc.wantOutEmpty && stdout != "" {
				t.Errorf("unexpected stdout: %q", stdout)
			}
			for _, sub := range tc.wantOutSubstrs {
				if !strings.Contains(stdout, sub) {
					t.Errorf("stdout = %q, want substring %q", stdout, sub)
				}
			}
			if tc.wantOutJSON {
				var payload map[string]any
				if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
					t.Errorf("invalid JSON stdout %q: %v", stdout, err)
				}
			}
			if tc.wantErrEmpty && stderr != "" {
				t.Errorf("unexpected stderr: %q", stderr)
			}
			if tc.wantErrPrefix != "" && !strings.HasPrefix(stderr, tc.wantErrPrefix) {
				t.Errorf("stderr = %q, want prefix %q", stderr, tc.wantErrPrefix)
			}
		})
	}
}

// TestBinarySignalShutdown verifies that outpost serve handles SIGINT and
// SIGTERM by shutting down cleanly with exit code 0 and removing its admin
// Unix socket. Skipped under -short.
func TestBinarySignalShutdown(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping compiled binary signal shutdown test in -short mode")
	}
	t.Parallel()

	signals := []struct {
		name string
		sig  os.Signal
	}{
		{name: "SIGINT", sig: syscall.SIGINT},
		{name: "SIGTERM", sig: syscall.SIGTERM},
	}

	for _, tc := range signals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			cfgPath := filepath.Join(home, "outpost.yaml")

			// Use a short temp dir instead of t.TempDir() to stay well below
			// Linux's 108-byte sun_path limit for Unix domain sockets.
			sockDir, err := os.MkdirTemp("", "op-m-*")
			if err != nil {
				t.Fatalf("MkdirTemp: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
			sockPath := filepath.Join(sockDir, "a.sock")

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen ephemeral port: %v", err)
			}
			listenAddr := ln.Addr().String()
			_ = ln.Close()

			env := isolatedEnv(home, sockDir)
			initArgs := []string{"init", "-c", cfgPath, "-s", sockPath, "--json"}
			code, stdout, stderr := runCompiledBinary(t, env, initArgs...)
			if code != 0 {
				t.Fatalf("init failed: code=%d stdout=%s stderr=%s", code, stdout, stderr)
			}

			rawCfg, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatalf("read config: %v", err)
			}
			patched := strings.ReplaceAll(
				string(rawCfg), config.DefaultListenAddr, listenAddr,
			)
			if patched == string(rawCfg) {
				t.Fatalf(
					"config did not contain default listen addr %q",
					config.DefaultListenAddr,
				)
			}
			if err := os.WriteFile(cfgPath, []byte(patched), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cmd := exec.CommandContext(
				t.Context(), compiledBinPath, "serve", "-c", cfgPath, "-s", sockPath,
			)
			cmd.Env = env

			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			if err := cmd.Start(); err != nil {
				t.Fatalf("start serve: %v", err)
			}

			var waitErr error
			done := make(chan struct{})
			go func() {
				waitErr = cmd.Wait()
				close(done)
			}()
			t.Cleanup(func() {
				select {
				case <-done:
				default:
					_ = cmd.Process.Kill()
					<-done
				}
			})

			hc := &http.Client{Timeout: 300 * time.Millisecond}
			ticker := time.NewTicker(25 * time.Millisecond)
			defer ticker.Stop()
			readyTimer := time.NewTimer(5 * time.Second)
			defer readyTimer.Stop()

			for ready := false; !ready; {
				select {
				case <-done:
					t.Fatalf(
						"serve exited prematurely: %v\nstdout=%s\nstderr=%s",
						waitErr, outBuf.String(), errBuf.String(),
					)
				case <-readyTimer.C:
					t.Fatalf("timed out waiting for serve readiness")
				case <-ticker.C:
					if _, sErr := os.Stat(sockPath); sErr != nil {
						continue
					}
					resp, hErr := hc.Get("http://" + listenAddr + "/healthz")
					if hErr != nil {
						continue
					}
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						ready = true
					}
				}
			}

			if err := cmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("signal %v: %v", tc.sig, err)
			}

			shutdownTimer := time.NewTimer(5 * time.Second)
			defer shutdownTimer.Stop()
			select {
			case <-done:
				if waitErr != nil {
					t.Fatalf(
						"serve exited with error after %v: %v (stderr=%s)",
						tc.sig, waitErr, errBuf.String(),
					)
				}
			case <-shutdownTimer.C:
				t.Fatalf("timed out waiting for serve shutdown after %v", tc.sig)
			}

			if _, err := os.Stat(sockPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf(
					"admin socket %s still exists after %v (err=%v)",
					sockPath, tc.sig, err,
				)
			}
		})
	}
}
