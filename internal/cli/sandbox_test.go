package cli

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestSandboxShimCommand(t *testing.T) {
	t.Run("command_flags", func(t *testing.T) {
		c := newSandboxShimCmd()
		if c.Use != "__sandbox-exec" ||
			!c.Hidden ||
			!c.DisableFlagParsing ||
			!c.SilenceUsage {
			t.Fatalf(
				"unexpected command settings: Use=%q Hidden=%v NoFlags=%v "+
					"SilenceUsage=%v",
				c.Use,
				c.Hidden,
				c.DisableFlagParsing,
				c.SilenceUsage,
			)
		}
	})

	t.Run("raw_arg_passthrough_and_success", func(t *testing.T) {
		prev := runSandboxShim
		t.Cleanup(func() { runSandboxShim = prev })

		var gotArgs []string
		runSandboxShim = func(args []string) error {
			gotArgs = append([]string(nil), args...)
			return nil
		}

		raw := []string{
			"--landlock",
			"--ro", "/usr",
			"--json",
			"--help",
			"--",
			"/bin/echo", "-n", "hi",
		}
		cliArgs := append([]string{"__sandbox-exec"}, raw...)
		stdout, stderr, err := runCLI(t, "", cliArgs...)
		if err != nil {
			t.Fatalf("__sandbox-exec returned unexpected error: %v", err)
		}
		if stdout != "" || stderr != "" {
			t.Fatalf(
				"expected empty output on success, stdout=%q stderr=%q",
				stdout,
				stderr,
			)
		}
		if !slices.Equal(gotArgs, raw) {
			t.Fatalf("passthrough args = %v, want %v", gotArgs, raw)
		}
	})

	t.Run("real_shim_errors_return_exit_1", func(t *testing.T) {
		for _, args := range [][]string{
			{"__sandbox-exec", "--invalid"},
			{"__sandbox-exec", "--help"},
			{"__sandbox-exec", "--"},
		} {
			stdout, stderr, err := runCLI(t, "", args...)
			exitErr, ok := errors.AsType[*ExitError](err)
			if !ok || exitErr.Code != 1 {
				t.Fatalf(
					"args=%v: got (%T %v), want ExitError(1)",
					args,
					err,
					err,
				)
			}
			if stdout != "" || !strings.Contains(stderr, "outpost sandbox shim:") {
				t.Fatalf(
					"args=%v: unexpected output stdout=%q stderr=%q",
					args,
					stdout,
					stderr,
				)
			}
		}
	})

	t.Run("wrapped_child_exit_code_propagated_silently", func(t *testing.T) {
		prev := runSandboxShim
		t.Cleanup(func() { runSandboxShim = prev })

		childErr := exec.Command("sh", "-c", "exit 42").Run()
		if childErr == nil {
			t.Fatal("expected non-zero exit from sh")
		}
		wrapped := fmt.Errorf("bridge child failed: %w", childErr)
		runSandboxShim = func([]string) error { return wrapped }

		stdout, stderr, err := runCLI(t, "", "__sandbox-exec", "--", "true")
		exitErr, ok := errors.AsType[*ExitError](err)
		if !ok || exitErr.Code != 42 {
			t.Fatalf("expected ExitError(42), got (%T %v)", err, err)
		}
		if !errors.Is(err, wrapped) {
			t.Fatalf("expected ExitError to unwrap to %v", wrapped)
		}
		if stdout != "" || stderr != "" {
			t.Fatalf(
				"child exit should not print shim stderr: stdout=%q stderr=%q",
				stdout,
				stderr,
			)
		}
	})

	t.Run("child_signal_exit_code_propagated_silently", func(t *testing.T) {
		prev := runSandboxShim
		t.Cleanup(func() { runSandboxShim = prev })

		sigErr := exec.Command("sh", "-c", "kill -TERM $$").Run()
		if sigErr == nil {
			t.Fatal("expected signal exit error from sh")
		}
		runSandboxShim = func([]string) error { return sigErr }

		wantCode := 128 + int(syscall.SIGTERM)
		stdout, stderr, err := runCLI(t, "", "__sandbox-exec", "--", "true")
		exitErr, ok := errors.AsType[*ExitError](err)
		if !ok || exitErr.Code != wantCode {
			t.Fatalf(
				"expected ExitError(%d) for SIGTERM, got (%T %v)",
				wantCode,
				err,
				err,
			)
		}
		if stdout != "" || stderr != "" {
			t.Fatalf(
				"signal exit should not print shim stderr: stdout=%q stderr=%q",
				stdout,
				stderr,
			)
		}
	})

	t.Run("synthetic_empty_exit_error_safe", func(t *testing.T) {
		prev := runSandboxShim
		t.Cleanup(func() { runSandboxShim = prev })

		runSandboxShim = func([]string) error { return &exec.ExitError{} }

		stdout, stderr, err := runCLI(t, "", "__sandbox-exec", "--", "true")
		exitErr, ok := errors.AsType[*ExitError](err)
		if !ok || exitErr.Code != 1 {
			t.Fatalf("expected ExitError(1), got (%T %v)", err, err)
		}
		if stdout != "" || stderr != "" {
			t.Fatalf(
				"empty ExitError should not print shim stderr: stdout=%q stderr=%q",
				stdout,
				stderr,
			)
		}
	})
}

func TestShimExitCode(t *testing.T) {
	if got := shimExitCode(nil); got != 1 {
		t.Fatalf("shimExitCode(nil) = %d, want 1", got)
	}
	if got := shimExitCode(&exec.ExitError{}); got != 1 {
		t.Fatalf("shimExitCode(empty) = %d, want 1", got)
	}

	codeErr := exec.Command("sh", "-c", "exit 7").Run()
	exitErr, ok := errors.AsType[*exec.ExitError](codeErr)
	if !ok {
		t.Fatalf("expected *exec.ExitError, got %T", codeErr)
	}
	if got := shimExitCode(exitErr); got != 7 {
		t.Fatalf("shimExitCode(exit 7) = %d, want 7", got)
	}

	sigErr := exec.Command("sh", "-c", "kill -KILL $$").Run()
	sigExitErr, ok := errors.AsType[*exec.ExitError](sigErr)
	if !ok {
		t.Fatalf("expected *exec.ExitError, got %T", sigErr)
	}
	if got, want := shimExitCode(sigExitErr), 128+int(syscall.SIGKILL); got != want {
		t.Fatalf("shimExitCode(SIGKILL) = %d, want %d", got, want)
	}
}
