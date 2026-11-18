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

type StdioTransport struct {
	name string
	cfg  config.UpstreamConfig
	env  map[string]string

	cmd     *exec.Cmd
	stdin   io.WriteCloser
	writeMu sync.Mutex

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

func (t *StdioTransport) Start(ctx context.Context) error {
	if t.cfg.Command == "" {
		return errors.New("stdio upstream requires non-empty command")
	}

	var cmd *exec.Cmd
	if t.cfg.Sandbox.Enabled {
		bwrapBin, err := exec.LookPath("bwrap")
		if err != nil {
			return fmt.Errorf("sandbox enabled but bwrap not found: %w", err)
		}
		args := t.buildBwrapArgs()
		cmd = exec.CommandContext(ctx, bwrapBin, args...)
	} else {
		cmd = exec.CommandContext(ctx, t.cfg.Command, t.cfg.Args...)
		cmd.Env = os.Environ()
		for k, v := range t.env {
			cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
		}
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start process: %w", err)
	}

	t.cmd = cmd
	t.stdin = stdin

	go t.readStdout(stdout)
	go t.readStderr(stderr)
	go t.waitProcess()

	return nil
}

func (t *StdioTransport) buildBwrapArgs() []string {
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

	// Explicit read-write workspace binds (must exist)
	for _, p := range t.cfg.Sandbox.RWBinds {
		expanded := config.ExpandPath(p)
		args = append(args, "--bind", expanded, expanded)
	}

	// Wipe host environment before injecting baseline + resolved secrets
	args = append(args, "--clearenv")

	mergedEnv := map[string]string{
		"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME": "/tmp",
		"LANG": "C.UTF-8",
	}
	for k, v := range t.env {
		mergedEnv[k] = v
	}

	keys := make([]string, 0, len(mergedEnv))
	for k := range mergedEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--setenv", k, mergedEnv[k])
	}

	// Namespace & privilege isolation
	args = append(args,
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--die-with-parent",
		"--cap-drop", "ALL",
	)
	if !t.cfg.Sandbox.Network {
		args = append(args, "--unshare-net")
	}

	args = append(args, "--", t.cfg.Command)
	args = append(args, t.cfg.Args...)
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
	})
	return closeErr
}
