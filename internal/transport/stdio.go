package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/config"
)

// =============================================================================
// Constants & types
// =============================================================================

// maxJSONRPCFrameSize bounds individual stdio NDJSON lines and HTTP/SSE JSON
// response frames at 10 MiB to prevent unbounded memory allocation.
const maxJSONRPCFrameSize = 10 * 1024 * 1024 // 10 MiB

// SandboxHook allows Linux kernel sandbox profiles (seccomp, Landlock, egress
// UDS bridge) to augment Bubblewrap process creation without introducing a
// direct dependency from `internal/transport` on `internal/sandbox`.
//
// In the proxy, `internal/sandbox.Manager` implements SandboxHook and is
// attached to sandboxed [StdioTransport] instances by `internal/daemon`.
//
// `PrepareCommand` returns extra `bwrap` CLI flags, inherited file descriptors
// (`ExtraFiles`), environment overrides, an optional command wrapper, and a
// cleanup callback invoked on exit or startup failure.
type SandboxHook interface {
	PrepareCommand(
		upstream string,
		cfg config.UpstreamConfig,
	) (
		extraBwrapArgs []string,
		extraFiles []*os.File,
		envOverrides map[string]string,
		wrapCmd func(bwrapBin string, args []string) (string, []string),
		cleanup func(),
		err error,
	)
}

// StdioTransport implements [UpstreamTransport] over newline-delimited JSON-RPC
// (`stdin`/`stdout`) for local MCP server subprocesses, optionally confined
// inside Linux Bubblewrap (`bwrap`).
//
// In the proxy, [Build] constructs StdioTransport for `stdio` upstreams,
// `internal/daemon` attaches `internal/sandbox.Manager` via
// [StdioTransport.SetSandboxHook],
// `internal/supervisor` manages Start/Done/PID/Close, and
// `internal/multiplexer` calls Send and reads frames from Receive.
//
// StdioTransport validates environment variable keys, passes secrets via
// `cmd.Env` rather than `--setenv` CLI args, drains stdout/stderr pipes before
// calling `cmd.Wait()`, and compacts multi-line JSON payloads into single-line
// NDJSON frames.
type StdioTransport struct {
	name string
	cfg  config.UpstreamConfig
	env  map[string]string

	stateMu     sync.RWMutex
	sandboxHook SandboxHook
	cmd         *exec.Cmd
	closed      bool

	stdin       io.WriteCloser
	writeMu     sync.Mutex
	hookCleanup func()
	cleanupOnce sync.Once
	ioWG        sync.WaitGroup

	recvCh   chan json.RawMessage
	doneCh   chan error
	closedCh chan struct{}

	stderrMu   sync.Mutex
	stderrTail []string

	closeOnce sync.Once
}

// =============================================================================
// Construction & configuration
// =============================================================================

// NewStdioTransport creates an unstarted [StdioTransport] for the named
// upstream using pre-resolved environment variables.
//
// In the proxy, [Build] calls NewStdioTransport when `cfg.Transport ==
// "stdio"`.
//
// `resolvedEnv` is cloned defensively so caller mutations do not affect child
// launches; call [StdioTransport.Start] before Send.
func NewStdioTransport(
	name string,
	cfg config.UpstreamConfig,
	resolvedEnv map[string]string,
) *StdioTransport {
	return &StdioTransport{
		name:     name,
		cfg:      cfg,
		env:      maps.Clone(resolvedEnv),
		recvCh:   make(chan json.RawMessage, 64),
		doneCh:   make(chan error, 1),
		closedCh: make(chan struct{}),
	}
}

// SetSandboxHook attaches a kernel sandbox orchestrator to this transport.
//
// In the proxy, `internal/daemon` calls SetSandboxHook when
// `cfg.Sandbox.Enabled` is true so `internal/sandbox` can apply seccomp,
// Landlock, and the egress proxy bridge.
//
// Must be called before [StdioTransport.Start]; safe against concurrent reads.
func (t *StdioTransport) SetSandboxHook(hook SandboxHook) {
	t.stateMu.Lock()
	t.sandboxHook = hook
	t.stateMu.Unlock()
}

// validateEnvMap rejects empty, leading-dash, `=`, NUL, and newline characters
// in environment variable keys.
func validateEnvMap(env map[string]string) error {
	for k := range env {
		if k == "" || strings.HasPrefix(k, "-") || strings.ContainsAny(k, "=\x00\r\n") {
			return fmt.Errorf("invalid environment variable name %q", k)
		}
	}
	return nil
}

// =============================================================================
// Process lifecycle
// =============================================================================

// Start validates environment keys, optionally prepares Bubblewrap and the
// [SandboxHook], spawns the child process, and starts stdout/stderr/wait
// goroutines.
//
// In the proxy, `internal/supervisor` calls Start on daemon startup and
// restart-with-backoff cycles.
//
// Fails if `cfg.Command` is empty, already started or closed, environment keys
// are invalid, `bwrap` is missing when sandboxed, or process creation fails.
func (t *StdioTransport) Start(ctx context.Context) error {
	if t.cfg.Command == "" {
		return errors.New("stdio upstream requires non-empty command")
	}
	if err := validateEnvMap(t.env); err != nil {
		return err
	}

	t.stateMu.RLock()
	if t.closed {
		t.stateMu.RUnlock()
		return errors.New("transport closed")
	}
	if t.cmd != nil {
		t.stateMu.RUnlock()
		return errors.New("transport already started")
	}
	hook := t.sandboxHook
	t.stateMu.RUnlock()

	var cmd *exec.Cmd
	var extraFiles []*os.File
	if t.cfg.Sandbox.Enabled {
		bwrapBin, err := exec.LookPath("bwrap")
		if err != nil {
			return fmt.Errorf("sandbox enabled but bwrap not found: %w", err)
		}

		var (
			extraArgs    []string
			envOverrides map[string]string
			wrapCmd      func(string, []string) (string, []string)
			cleanup      func()
		)
		if hook != nil {
			extraArgs, extraFiles, envOverrides, wrapCmd, cleanup, err =
				hook.PrepareCommand(t.name, t.cfg)
			if err != nil {
				return fmt.Errorf("prepare sandbox: %w", err)
			}
			t.stateMu.Lock()
			t.hookCleanup = cleanup
			t.stateMu.Unlock()
			if err := validateEnvMap(envOverrides); err != nil {
				t.closeHookResources(extraFiles)
				return err
			}
		}

		args := t.buildBwrapArgs(extraArgs, wrapCmd)
		cmd = exec.CommandContext(ctx, bwrapBin, args...)
		// Pass sanitized environment via cmd.Env rather than `--setenv` CLI
		// flags so secrets never leak in /proc/<pid>/cmdline.
		cmd.Env = t.buildSandboxEnv(envOverrides)
		if len(extraFiles) > 0 {
			cmd.ExtraFiles = extraFiles
		}
	} else {
		cmd = exec.CommandContext(ctx, t.cfg.Command, t.cfg.Args...)
		envMap := make(map[string]string)
		for _, kv := range os.Environ() {
			if k, v, ok := strings.Cut(kv, "="); ok {
				envMap[k] = v
			}
		}
		for k, v := range t.env {
			envMap[k] = v
		}
		keys := make([]string, 0, len(envMap))
		for k := range envMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		cmd.Env = make([]string, 0, len(keys))
		for _, k := range keys {
			cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, envMap[k]))
		}
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.closeHookResources(extraFiles)
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.closeHookResources(extraFiles)
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.closeHookResources(extraFiles)
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		t.closeHookResources(extraFiles)
		return fmt.Errorf("start process: %w", err)
	}
	// Parent closes ExtraFiles copies now that the child inherited them.
	for _, f := range extraFiles {
		_ = f.Close()
	}

	t.stateMu.Lock()
	if t.closed {
		t.stateMu.Unlock()
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		t.runHookCleanup()
		return errors.New("transport closed")
	}
	t.cmd = cmd
	t.stateMu.Unlock()

	t.writeMu.Lock()
	t.stdin = stdin
	t.writeMu.Unlock()

	t.ioWG.Add(2)
	go t.readStdout(stdout)
	go t.readStderr(stderr)
	go t.waitProcess(cmd)

	return nil
}

// Send writes msg as a single-line NDJSON frame to the child process stdin.
//
// In the proxy, `internal/multiplexer` calls Send to forward JSON-RPC requests
// and notifications to `stdio` MCP servers.
//
// Multi-line JSON payloads are compacted before writing so each line holds one
// message; serialized via `writeMu`, respects `ctx.Err()`, and fails if the
// transport has not started or is closed.
func (t *StdioTransport) Send(ctx context.Context, msg json.RawMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.stdin == nil {
		return errors.New("transport not started")
	}

	frame := []byte(msg)
	if bytes.ContainsAny(frame, "\r\n") {
		var compact bytes.Buffer
		if err := json.Compact(&compact, frame); err != nil {
			return fmt.Errorf("compact json-rpc frame: %w", err)
		}
		frame = compact.Bytes()
	}

	payload := make([]byte, 0, len(frame)+1)
	payload = append(payload, frame...)
	payload = append(payload, '\n')

	_, err := t.stdin.Write(payload)
	return err
}

// Receive returns the channel of valid JSON-RPC frames read from stdout.
//
// In the proxy, `internal/multiplexer` consumes Receive to correlate upstream
// responses with pending requests.
//
// Closed automatically once stdout reaches EOF or Close shuts down the reader.
func (t *StdioTransport) Receive() <-chan json.RawMessage {
	return t.recvCh
}

// Done returns a channel that receives the child exit error (if any) and
// closes once stdout/stderr have drained and `cmd.Wait()` returns.
//
// In the proxy, `internal/supervisor` monitors Done to trigger crash detection
// and restart-with-backoff.
//
// Only one value (or nil) is emitted before closing.
func (t *StdioTransport) Done() <-chan error {
	return t.doneCh
}

// PID returns the OS process ID of the running child process, or 0 if not
// started.
//
// In the proxy, `internal/supervisor` reports PID for status and health
// inspection.
//
// Safe for concurrent use.
func (t *StdioTransport) PID() int {
	t.stateMu.RLock()
	cmd := t.cmd
	t.stateMu.RUnlock()
	if cmd != nil && cmd.Process != nil {
		return cmd.Process.Pid
	}
	return 0
}

// Close closes stdin, kills the child process if still running, unblocks any
// pending stdout delivery, and runs [SandboxHook] cleanup.
//
// In the proxy, `internal/supervisor` calls Close during shutdown or upstream
// restarts.
//
// Idempotent and safe to call concurrently with [StdioTransport.Send] and
// [StdioTransport.Start]; ignores `os.ErrProcessDone`.
func (t *StdioTransport) Close() error {
	var closeErr error
	t.closeOnce.Do(func() {
		t.stateMu.Lock()
		t.closed = true
		close(t.closedCh)
		cmd := t.cmd
		t.stateMu.Unlock()

		t.writeMu.Lock()
		if t.stdin != nil {
			_ = t.stdin.Close()
			t.stdin = nil
		}
		t.writeMu.Unlock()

		if cmd != nil && cmd.Process != nil {
			if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				closeErr = err
			}
		}
		t.runHookCleanup()
	})
	return closeErr
}

// LastStderr returns up to the last 10 stderr lines emitted by the child
// process, joined by `" | "`.
//
// In the proxy, `waitProcess` includes LastStderr when wrapping non-zero child
// exit errors for `internal/supervisor` logging and diagnostics.
//
// Safe for concurrent use while the subprocess is running.
func (t *StdioTransport) LastStderr() string {
	t.stderrMu.Lock()
	defer t.stderrMu.Unlock()
	return strings.Join(t.stderrTail, " | ")
}

// =============================================================================
// Sandbox & pipe helpers
// =============================================================================

// runHookCleanup executes any attached [SandboxHook] cleanup callback at most
// once, reading `t.hookCleanup` safely under `t.stateMu`.
func (t *StdioTransport) runHookCleanup() {
	t.cleanupOnce.Do(func() {
		t.stateMu.RLock()
		fn := t.hookCleanup
		t.stateMu.RUnlock()
		if fn != nil {
			fn()
		}
	})
}

// closeHookResources closes parent copies of extraFiles and triggers
// [StdioTransport.runHookCleanup].
func (t *StdioTransport) closeHookResources(extraFiles []*os.File) {
	for _, f := range extraFiles {
		_ = f.Close()
	}
	t.runHookCleanup()
}

// buildSandboxEnv merges minimal container defaults with pre-resolved vault
// secrets and sandbox hook overrides.
func (t *StdioTransport) buildSandboxEnv(overrides map[string]string) []string {
	mergedEnv := map[string]string{
		"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME": "/tmp",
		"LANG": "C.UTF-8",
	}
	for k, v := range t.env {
		mergedEnv[k] = v
	}
	for k, v := range overrides {
		mergedEnv[k] = v
	}

	keys := make([]string, 0, len(mergedEnv))
	for k := range mergedEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	envSlice := make([]string, 0, len(keys))
	for _, k := range keys {
		envSlice = append(envSlice, fmt.Sprintf("%s=%s", k, mergedEnv[k]))
	}
	return envSlice
}

// buildBwrapArgs constructs Bubblewrap isolation flags, mounts, namespace
// settings, hook flags, and target command wrapper arguments.
func (t *StdioTransport) buildBwrapArgs(
	extraArgs []string,
	wrapCmd func(string, []string) (string, []string),
) []string {
	args := []string{
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--tmpfs", "/home",
	}

	// Read-only system/tool binds (skip empty entries or absent host paths).
	for _, p := range t.cfg.Sandbox.ROBinds {
		expanded := config.ExpandPath(strings.TrimSpace(p))
		if expanded == "" {
			continue
		}
		if _, err := os.Stat(expanded); err == nil {
			args = append(args, "--ro-bind", expanded, expanded)
		}
	}

	// Explicit read-write workspace binds (skip empty entries).
	for _, p := range t.cfg.Sandbox.RWBinds {
		expanded := config.ExpandPath(strings.TrimSpace(p))
		if expanded == "" {
			continue
		}
		args = append(args, "--bind", expanded, expanded)
	}

	// Namespace & privilege isolation.
	args = append(args,
		"--new-session",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--die-with-parent",
		"--cap-drop", "ALL",
	)
	if !t.cfg.Sandbox.Network || len(t.cfg.Sandbox.AllowedDomains) > 0 {
		args = append(args, "--unshare-net")
	}

	args = append(args, extraArgs...)

	targetCmd := t.cfg.Command
	targetArgs := t.cfg.Args
	if wrapCmd != nil {
		targetCmd, targetArgs = wrapCmd(targetCmd, targetArgs)
	}

	args = append(args, "--", targetCmd)
	args = append(args, targetArgs...)
	return args
}

// readStdout scans newline-delimited JSON-RPC frames from r and emits valid
// JSON payloads on `t.recvCh` until EOF or close.
func (t *StdioTransport) readStdout(r io.Reader) {
	defer t.ioWG.Done()
	defer close(t.recvCh)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxJSONRPCFrameSize)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		raw := json.RawMessage(append([]byte(nil), line...))
		if !json.Valid(raw) {
			t.appendStderr(fmt.Sprintf("non-json stdout line: %s", line))
			continue
		}
		select {
		case t.recvCh <- raw:
		case <-t.closedCh:
			return
		}
	}
	if err := scanner.Err(); err != nil {
		t.appendStderr(fmt.Sprintf("stdout scanner error: %v", err))
		_ = t.Close()
	}
}

// readStderr captures lines emitted on child stderr into the rolling tail.
func (t *StdioTransport) readStderr(r io.Reader) {
	defer t.ioWG.Done()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		t.appendStderr(scanner.Text())
	}
}

// appendStderr records line in the bounded 10-line diagnostic tail.
func (t *StdioTransport) appendStderr(line string) {
	t.stderrMu.Lock()
	defer t.stderrMu.Unlock()
	if len(t.stderrTail) >= 10 {
		t.stderrTail = t.stderrTail[1:]
	}
	t.stderrTail = append(t.stderrTail, line)
}

// waitProcess waits for stdout/stderr readers to drain, reaps cmd, runs sandbox
// cleanup, and publishes the wrapped exit error onto `t.doneCh`.
func (t *StdioTransport) waitProcess(cmd *exec.Cmd) {
	// Drain stdout and stderr pipes completely before calling cmd.Wait().
	t.ioWG.Wait()
	err := cmd.Wait()
	if err != nil {
		if tail := t.LastStderr(); tail != "" {
			err = fmt.Errorf("%w (stderr: %s)", err, tail)
		}
	}
	t.runHookCleanup()
	t.doneCh <- err
	close(t.doneCh)
}
