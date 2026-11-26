package transport

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/config"
)

const maxJSONRPCFrameSize = 10 * 1024 * 1024 // 10 MiB

// SandboxHook allows Phase 4 kernel sandbox profiles (seccomp, Landlock, egress
// UDS bridge) to augment bwrap process creation without importing sandbox from transport.
type SandboxHook interface {
	PrepareCommand(upstream string, cfg config.UpstreamConfig) (extraBwrapArgs []string, extraFiles []*os.File, envOverrides map[string]string, wrapCmd func(bwrapBin string, args []string) (string, []string), cleanup func(), err error)
}

type StdioTransport struct {
	name        string
	cfg         config.UpstreamConfig
	env         map[string]string
	sandboxHook SandboxHook

	cmd         *exec.Cmd
	stdin       io.WriteCloser
	writeMu     sync.Mutex
	hookCleanup func()
	cleanupOnce sync.Once

	recvCh chan json.RawMessage
	doneCh chan error

	stderrMu   sync.Mutex
	stderrTail []string

	closeOnce sync.Once
}

func NewStdioTransport(name string, cfg config.UpstreamConfig, resolvedEnv map[string]string) *StdioTransport {
	return &StdioTransport{
		name:   name,
		cfg:    cfg,
		env:    resolvedEnv,
		recvCh: make(chan json.RawMessage, 64),
		doneCh: make(chan error, 1),
	}
}

// SetSandboxHook attaches a kernel sandbox orchestrator to this transport.
func (t *StdioTransport) SetSandboxHook(hook SandboxHook) {
	t.sandboxHook = hook
}

func validateEnvMap(env map[string]string) error {
	for k := range env {
		if k == "" || strings.HasPrefix(k, "-") || strings.ContainsAny(k, "=\x00\r\n") {
			return fmt.Errorf("invalid environment variable name %q", k)
		}
	}
	return nil
}

func (t *StdioTransport) Start(ctx context.Context) error {
	if t.cfg.Command == "" {
		return errors.New("stdio upstream requires non-empty command")
	}
	if err := validateEnvMap(t.env); err != nil {
		return err
	}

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
		if t.sandboxHook != nil {
			extraArgs, extraFiles, envOverrides, wrapCmd, cleanup, err = t.sandboxHook.PrepareCommand(t.name, t.cfg)
			if err != nil {
				return fmt.Errorf("prepare sandbox: %w", err)
			}
			t.hookCleanup = cleanup
		}

		args := t.buildBwrapArgs(extraArgs, wrapCmd)
		cmd = exec.CommandContext(ctx, bwrapBin, args...)
		// Pass sanitized environment (including vault secrets) via cmd.Env
		// rather than `--setenv` CLI args so secrets never leak in /proc/<pid>/cmdline.
		cmd.Env = t.buildSandboxEnv(envOverrides)
		if len(extraFiles) > 0 {
			cmd.ExtraFiles = extraFiles
		}
	} else {
		cmd = exec.CommandContext(ctx, t.cfg.Command, t.cfg.Args...)
		cmd.Env = os.Environ()
		for k, v := range t.env {
			cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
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
	// Parent closes pipe read ends passed via ExtraFiles now that child inherited them.
	for _, f := range extraFiles {
		_ = f.Close()
	}

	t.cmd = cmd
	t.stdin = stdin

	go t.readStdout(stdout)
	go t.readStderr(stderr)
	go t.waitProcess()

	return nil
}

func (t *StdioTransport) runHookCleanup() {
	t.cleanupOnce.Do(func() {
		if t.hookCleanup != nil {
			t.hookCleanup()
		}
	})
}

func (t *StdioTransport) closeHookResources(extraFiles []*os.File) {
	for _, f := range extraFiles {
		_ = f.Close()
	}
	t.runHookCleanup()
}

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

func (t *StdioTransport) buildBwrapArgs(extraArgs []string, wrapCmd func(string, []string) (string, []string)) []string {
	args := []string{
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--tmpfs", "/home",
	}

	// Read-only system/tool binds (skip optional system dirs if absent on host)
	for _, p := range t.cfg.Sandbox.ROBinds {
		expanded := config.ExpandPath(p)
		if _, err := os.Stat(expanded); err == nil {
			args = append(args, "--ro-bind", expanded, expanded)
		}
	}

	// Explicit read-write workspace binds
	for _, p := range t.cfg.Sandbox.RWBinds {
		expanded := config.ExpandPath(p)
		args = append(args, "--bind", expanded, expanded)
	}

	// Namespace & privilege isolation
	args = append(args,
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

func (t *StdioTransport) readStdout(r io.Reader) {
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
		t.recvCh <- raw
	}
	if err := scanner.Err(); err != nil {
		t.appendStderr(fmt.Sprintf("stdout scanner error: %v", err))
	}
}

func (t *StdioTransport) readStderr(r io.Reader) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		t.appendStderr(scanner.Text())
	}
}

func (t *StdioTransport) appendStderr(line string) {
	t.stderrMu.Lock()
	defer t.stderrMu.Unlock()
	if len(t.stderrTail) >= 10 {
		t.stderrTail = t.stderrTail[1:]
	}
	t.stderrTail = append(t.stderrTail, line)
}

func (t *StdioTransport) LastStderr() string {
	t.stderrMu.Lock()
	defer t.stderrMu.Unlock()
	return strings.Join(t.stderrTail, " | ")
}

func (t *StdioTransport) waitProcess() {
	err := t.cmd.Wait()
	if err != nil {
		if tail := t.LastStderr(); tail != "" {
			err = fmt.Errorf("%w (stderr: %s)", err, tail)
		}
	}
	t.runHookCleanup()
	t.doneCh <- err
	close(t.doneCh)
}

func (t *StdioTransport) Send(ctx context.Context, msg json.RawMessage) error {
	if t.stdin == nil {
		return errors.New("transport not started")
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	payload := make([]byte, 0, len(msg)+1)
	payload = append(payload, msg...)
	payload = append(payload, '\n')

	_, err := t.stdin.Write(payload)
	return err
}

func (t *StdioTransport) Receive() <-chan json.RawMessage {
	return t.recvCh
}

func (t *StdioTransport) Done() <-chan error {
	return t.doneCh
}

func (t *StdioTransport) PID() int {
	if t.cmd != nil && t.cmd.Process != nil {
		return t.cmd.Process.Pid
	}
	return 0
}

func (t *StdioTransport) Close() error {
	var closeErr error
	t.closeOnce.Do(func() {
		if t.stdin != nil {
			_ = t.stdin.Close()
		}
		if t.cmd != nil && t.cmd.Process != nil {
			closeErr = t.cmd.Process.Kill()
		}
		t.runHookCleanup()
	})
	return closeErr
}
