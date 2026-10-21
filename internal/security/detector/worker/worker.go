// Package worker implements Outpost's prompt-injection detector on top of the
// bundled outpost-detector worker: a local ONNX classifier supervised as a
// child process and spoken to over newline-delimited JSON on stdio.
//
// The client is fail-closed by design. Any startup failure, crash, timeout,
// malformed response or unexpected label makes the current call return an
// error; the security inspector treats that as a blocked scan. A worker that
// dies is restarted on the next call.
package worker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/security"
)

const (
	// DefaultTimeout bounds one probe or classify call when the config does
	// not set a timeout.
	DefaultTimeout = 30 * time.Second
	// maxResponseBytes bounds a single worker response line.
	maxResponseBytes = 1 << 20
	// shutdownGrace is how long Close waits for the worker to exit on its own.
	shutdownGrace = 3 * time.Second
)

// Config describes one detector worker instance.
type Config struct {
	// Path is the worker executable. When empty, ResolvePath is used.
	Path string
	// ModelPath and TokenizerPath are the resolved model artifacts.
	ModelPath     string
	TokenizerPath string
	// Model and Revision are reported in health information.
	Model    string
	Revision string
	// Labels are the classifier outputs in logits order; they must be exactly
	// SAFE and INJECTION.
	Labels []string
	// MaxTokens is the model's maximum sequence length; Window, Overlap and
	// Batch configure token-aware windowing inside the worker.
	MaxTokens int
	Window    int
	Overlap   int
	Batch     int
	// Timeout bounds one probe or classify call.
	Timeout time.Duration
	// Logger receives worker diagnostics; the default discards them.
	Logger *slog.Logger
}

// Client supervises one detector worker process and implements
// security.Detector.
type Client struct {
	cfg Config
	log *slog.Logger

	mu     sync.Mutex
	proc   *process
	nextID uint64
}

type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	waitCh chan error
}

// New validates the worker configuration and returns a client. The worker
// process itself starts lazily, on the first Probe or Detect call.
func New(cfg Config) (*Client, error) {
	if cfg.Path == "" {
		path, err := ResolvePath()
		if err != nil {
			return nil, err
		}
		cfg.Path = path
	}
	for _, check := range []struct {
		what string
		path string
	}{
		{"worker executable", cfg.Path},
		{"model", cfg.ModelPath},
		{"tokenizer", cfg.TokenizerPath},
	} {
		if err := requireRegularFile(check.path); err != nil {
			return nil, fmt.Errorf("detector %s: %w", check.what, err)
		}
	}
	if !slices.Equal(cfg.Labels, []string{security.LabelSafe, security.LabelInjection}) {
		return nil, fmt.Errorf("detector labels must be exactly [%s %s], got %v",
			security.LabelSafe, security.LabelInjection, cfg.Labels)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 2048
	}
	if cfg.Window <= 0 || cfg.Window > cfg.MaxTokens {
		cfg.Window = cfg.MaxTokens
	}
	if cfg.Overlap < 0 || cfg.Overlap >= cfg.Window {
		cfg.Overlap = 0
	}
	if cfg.Batch <= 0 {
		cfg.Batch = 4
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{cfg: cfg, log: log}, nil
}

// Name implements security.Detector.
func (c *Client) Name() string { return "onnx" }

// request is one JSON line sent to the worker.
type request struct {
	ID     uint64   `json:"id"`
	Method string   `json:"method"`
	Texts  []string `json:"texts,omitempty"`
}

// result is one classifier verdict in the worker protocol.
type result struct {
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

type probeResponse struct {
	Labels    []string `json:"labels"`
	MaxTokens int      `json:"max_tokens"`
	Window    int      `json:"window"`
	Overlap   int      `json:"overlap"`
	Model     string   `json:"model,omitempty"`
	Revision  string   `json:"revision,omitempty"`
}

type response struct {
	ID      uint64         `json:"id"`
	OK      bool           `json:"ok"`
	Error   string         `json:"error,omitempty"`
	Probe   *probeResponse `json:"probe,omitempty"`
	Results []result       `json:"results,omitempty"`
}

// Probe implements security.Detector. It starts the worker if necessary and
// verifies that it reports exactly the configured labels.
func (c *Client) Probe(ctx context.Context) (security.DetectorInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.call(ctx, request{Method: "probe"})
	if err != nil {
		c.stop()
		return security.DetectorInfo{}, err
	}
	if resp.Probe == nil {
		c.stop()
		return security.DetectorInfo{}, errors.New("detector worker probe returned no information")
	}
	labels := append([]string(nil), resp.Probe.Labels...)
	sort.Strings(labels)
	if !slices.Equal(labels, []string{security.LabelInjection, security.LabelSafe}) {
		c.stop()
		return security.DetectorInfo{}, fmt.Errorf("detector worker reports labels %v, expected [%s %s]",
			resp.Probe.Labels, security.LabelSafe, security.LabelInjection)
	}
	return security.DetectorInfo{
		Model:    c.cfg.Model,
		Revision: c.cfg.Revision,
		Labels:   labels,
	}, nil
}

// Detect implements security.Detector. Results are returned in input order.
func (c *Client) Detect(ctx context.Context, texts []string) ([]security.Assessment, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.call(ctx, request{Method: "classify", Texts: texts})
	if err != nil {
		c.stop()
		return nil, err
	}
	if len(resp.Results) != len(texts) {
		c.stop()
		return nil, fmt.Errorf("detector worker returned %d results for %d inputs", len(resp.Results), len(texts))
	}
	out := make([]security.Assessment, len(resp.Results))
	for i, r := range resp.Results {
		switch r.Label {
		case security.LabelSafe, security.LabelInjection:
		default:
			c.stop()
			return nil, fmt.Errorf("detector worker returned unknown label %q", r.Label)
		}
		if math.IsNaN(r.Score) || math.IsInf(r.Score, 0) || r.Score < 0 || r.Score > 1 {
			c.stop()
			return nil, fmt.Errorf("detector worker returned invalid score %v for label %s", r.Score, r.Label)
		}
		out[i] = security.Assessment{Label: r.Label, Score: r.Score}
	}
	return out, nil
}

// Close stops the worker. It is safe to call more than once.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.proc
	if p == nil {
		return nil
	}
	c.proc = nil
	// Ask nicely first; the worker replies and exits on a clean shutdown.
	c.nextID++
	line, err := json.Marshal(request{ID: c.nextID, Method: "shutdown"})
	if err == nil {
		line = append(line, '\n')
		_, _ = p.stdin.Write(line)
	}
	_ = p.stdin.Close()
	select {
	case <-p.waitCh:
	case <-time.After(shutdownGrace):
		_ = p.cmd.Process.Kill()
		<-p.waitCh
	}
	return nil
}

// call ensures a worker is running and exchanges one request with it. The
// caller must hold c.mu.
func (c *Client) call(ctx context.Context, req request) (response, error) {
	if err := c.ensure(); err != nil {
		return response{}, err
	}
	return c.exchange(ctx, req)
}

// ensure starts a worker when none is running, restarting one that exited.
func (c *Client) ensure() error {
	if c.proc != nil {
		select {
		case err := <-c.proc.waitCh:
			c.log.Warn("detector worker exited, restarting", "error", err)
			c.proc = nil
		default:
			return nil
		}
	}
	return c.start()
}

func (c *Client) start() error {
	args := []string{
		"--model", c.cfg.ModelPath,
		"--tokenizer", c.cfg.TokenizerPath,
		"--labels", strings.Join(c.cfg.Labels, ","),
		"--max-tokens", strconv.Itoa(c.cfg.MaxTokens),
		"--window", strconv.Itoa(c.cfg.Window),
		"--overlap", strconv.Itoa(c.cfg.Overlap),
		"--batch", strconv.Itoa(c.cfg.Batch),
		"--model-id", c.cfg.Model,
		"--revision", c.cfg.Revision,
	}
	cmd := exec.Command(c.cfg.Path, args...)
	cmd.Stderr = &stderrWriter{log: c.log}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("creating detector worker stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("creating detector worker stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting detector worker %s: %w", c.cfg.Path, err)
	}
	p := &process{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReaderSize(stdout, 64<<10),
		waitCh: make(chan error, 1),
	}
	c.proc = p
	go func() { p.waitCh <- p.cmd.Wait() }()
	c.log.Debug("detector worker started", "path", c.cfg.Path, "pid", cmd.Process.Pid)
	return nil
}

// exchange writes one request and reads one response, bounded by the
// configured timeout and the caller's context. The caller must hold c.mu.
func (c *Client) exchange(ctx context.Context, req request) (response, error) {
	p := c.proc
	c.nextID++
	req.ID = c.nextID
	line, err := json.Marshal(req)
	if err != nil {
		return response{}, fmt.Errorf("encoding detector worker request: %w", err)
	}
	line = append(line, '\n')
	if _, err := p.stdin.Write(line); err != nil {
		return response{}, fmt.Errorf("writing to detector worker: %w", err)
	}

	timeout := c.cfg.Timeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	if timeout <= 0 {
		return response{}, ctx.Err()
	}

	type readResult struct {
		line []byte
		err  error
	}
	read := make(chan readResult, 1)
	go func() {
		line, err := p.stdout.ReadBytes('\n')
		read <- readResult{line: line, err: err}
	}()

	select {
	case <-ctx.Done():
		return response{}, ctx.Err()
	case <-time.After(timeout):
		return response{}, fmt.Errorf("detector worker did not answer within %s", timeout)
	case r := <-read:
		if r.err != nil {
			if errors.Is(r.err, io.EOF) {
				return response{}, errors.New("detector worker exited unexpectedly")
			}
			return response{}, fmt.Errorf("reading from detector worker: %w", r.err)
		}
		if len(r.line) > maxResponseBytes {
			return response{}, fmt.Errorf("detector worker response exceeds %d bytes", maxResponseBytes)
		}
		var resp response
		if err := json.Unmarshal(r.line, &resp); err != nil {
			return response{}, fmt.Errorf("decoding detector worker response: %w", err)
		}
		if resp.ID != req.ID {
			return response{}, fmt.Errorf("detector worker answered request %d with id %d", req.ID, resp.ID)
		}
		if !resp.OK {
			return response{}, fmt.Errorf("detector worker error: %s", security.SanitizeDiagnostic(resp.Error))
		}
		return resp, nil
	}
}

// stop terminates the current worker, if any, and forgets it so the next call
// starts a fresh one. The caller must hold c.mu.
func (c *Client) stop() {
	p := c.proc
	if p == nil {
		return
	}
	c.proc = nil
	_ = p.stdin.Close()
	_ = p.cmd.Process.Kill()
	select {
	case <-p.waitCh:
	case <-time.After(5 * time.Second):
		c.log.Warn("detector worker did not exit after kill")
	}
}

type stderrWriter struct {
	log *slog.Logger
}

func (w *stderrWriter) Write(b []byte) (int, error) {
	if msg := security.SanitizeDiagnostic(string(b)); msg != "" {
		w.log.Debug("detector worker: " + msg)
	}
	return len(b), nil
}
