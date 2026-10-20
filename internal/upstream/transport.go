package upstream

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"sync"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// buildTransport constructs the MCP transport for an upstream server.
func buildTransport(name string, s config.Server, log *slog.Logger) (mcp.Transport, error) {
	switch s.Transport {
	case config.TransportStdio:
		if s.Command == "" {
			return nil, fmt.Errorf("stdio transport requires a command")
		}
		cmd := exec.Command(s.Command, s.Args...)
		cmd.Dir = s.Dir
		cmd.Env = mergeEnv(os.Environ(), s.Env)
		configureCommand(cmd)
		stderr := newLineWriter(log, name)
		cmd.Stderr = stderr
		return &managedCommandTransport{
			inner:  &mcp.CommandTransport{Command: cmd},
			cmd:    cmd,
			stderr: stderr,
		}, nil
	case config.TransportHTTP:
		if s.URL == "" {
			return nil, fmt.Errorf("http transport requires a url")
		}
		if err := config.ValidateHTTPURL(s.URL); err != nil {
			return nil, err
		}
		base := http.DefaultTransport
		if len(s.Headers) > 0 {
			base = &headerTransport{base: base, headers: s.Headers}
		}
		return &mcp.StreamableClientTransport{
			Endpoint:   s.URL,
			HTTPClient: &http.Client{Transport: base},
		}, nil
	default:
		return nil, fmt.Errorf("unknown transport %q", s.Transport)
	}
}

// managedCommandTransport wraps the SDK command transport so Outpost can flush
// the final stderr line and clean up a process group after the session closes.
type managedCommandTransport struct {
	inner  mcp.Transport
	cmd    *exec.Cmd
	stderr *lineWriter
}

func (t *managedCommandTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.inner.Connect(ctx)
	if err != nil {
		t.flushStderr()
		killProcessGroup(t.cmd)
		return nil, err
	}
	return &managedCommandConnection{Connection: conn, cmd: t.cmd, stderr: t.stderr}, nil
}

type managedCommandConnection struct {
	mcp.Connection
	cmd    *exec.Cmd
	stderr *lineWriter
}

func (c *managedCommandConnection) Close() error {
	err := c.Connection.Close()
	if c.stderr != nil {
		c.stderr.Flush()
	}
	killProcessGroup(c.cmd)
	return err
}

func (t *managedCommandTransport) flushStderr() {
	if t.stderr != nil {
		t.stderr.Flush()
	}
}

// mergeEnv overlays extra on top of base, keeping deterministic order.
func mergeEnv(base []string, extra map[string]string) []string {
	if len(extra) == 0 {
		return base
	}
	env := make(map[string]string, len(base)+len(extra))
	order := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		k := kv
		if i := indexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		if _, seen := env[k]; !seen {
			order = append(order, k)
		}
		env[k] = kv
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, seen := env[k]; !seen {
			order = append(order, k)
		}
		env[k] = k + "=" + extra[k]
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, env[k])
	}
	return out
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// headerTransport injects configured headers (e.g. upstream auth) into every
// request without mutating the caller's request.
type headerTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header, len(t.headers))
	}
	for k, v := range t.headers {
		clone.Header.Set(k, v)
	}
	return t.base.RoundTrip(clone)
}

// lineWriter buffers a child process's stderr and emits one log line per line.
type lineWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	log *slog.Logger
}

func newLineWriter(log *slog.Logger, prefix string) *lineWriter {
	if log == nil {
		return &lineWriter{}
	}
	return &lineWriter{log: log.With("upstream", prefix)}
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	w.buf.Write(p)
	w.flushLocked()
	return n, nil
}

// Flush emits any complete lines plus a final unterminated line. It is called
// when the child exits.
func (w *lineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flushLocked()
	text := string(bytes.TrimRight(w.buf.Bytes(), "\r\n"))
	w.buf.Reset()
	if text != "" && w.log != nil {
		w.log.Debug("upstream stderr", "line", text)
	}
}

func (w *lineWriter) flushLocked() {
	for {
		line, err := w.buf.ReadBytes('\n')
		if err != nil {
			// No complete line yet; keep the remainder buffered.
			w.buf.Write(line)
			return
		}
		text := string(bytes.TrimRight(line, "\r\n"))
		if text != "" && w.log != nil {
			w.log.Debug("upstream stderr", "line", text)
		}
	}
}
