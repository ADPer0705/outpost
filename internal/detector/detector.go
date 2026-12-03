package detector

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

const (
	// workerCallTimeout bounds each runtime `"classify"` or `"embed"` stdio IPC
	// round-trip in [Service.ClassifyInjection] and [Service.EmbedClauses] so
	// multi-window CPU ONNX inference and 64-clause embedding batches complete
	// without premature timeout kills while still bounding a stalled worker well
	// within MCP request timeouts.
	workerCallTimeout = 5 * time.Second

	// workerProbeTimeout bounds the startup `"probe"` IPC round-trip while ONNX
	// Runtime initializes and loads model weights.
	workerProbeTimeout = 5 * time.Second

	// workerShutdownTimeout bounds the graceful `"shutdown"` RPC and process
	// exit wait in [Service.Close] before falling back to process-group `SIGKILL`.
	workerShutdownTimeout = 200 * time.Millisecond

	// defaultRespawnBaseDelay is the initial cooldown before attempting to
	// respawn a previously-ready worker after a runtime crash or timeout kill.
	defaultRespawnBaseDelay = 1 * time.Second

	// defaultRespawnMaxDelay caps exponential respawn backoff.
	defaultRespawnMaxDelay = 30 * time.Second

	// defaultMaxRespawnFailures caps consecutive failed respawns (or crashes
	// occurring before `defaultRespawnStableUptime`) before halting retries.
	defaultMaxRespawnFailures = 5

	// defaultRespawnStableUptime is the minimum continuous healthy duration
	// required to reset `consecutiveFails`.
	defaultRespawnStableUptime = 30 * time.Second

	// defaultRespawnRateWindow and defaultMaxRespawnsPerWindow limit total
	// respawn attempts within a sliding window so flapping workers cannot fork
	// in a tight loop.
	defaultRespawnRateWindow    = 60 * time.Second
	defaultMaxRespawnsPerWindow = 5

	// maxWorkerStderrBytes bounds captured worker stderr per spawned process to
	// the last 8 KiB so startup/runtime diagnostics survive without unbounded
	// memory growth.
	maxWorkerStderrBytes = 8 * 1024
)

// failModeEscalateFloor is the minimum injection score applied when
// `DetectorConfig.Enabled` is true, `FailMode` is `"closed"`, `"escalate"`, or
// empty (`""`, defaulting to `"escalate"`), and the ONNX classifier is
// unavailable or fails mid-call. At `0.50`, `internal/session` uses `weight =
// 0.85`, raising a clean session to `42.5` (`ELEVATED`, `>= 30`) immediately.
const failModeEscalateFloor float32 = 0.50

// tailBuffer is a concurrency-safe io.Writer retaining at most the last cap
// bytes written to it so noisy child stderr never blocks pipe writes or grows
// memory without bound.
type tailBuffer struct {
	mu  sync.Mutex
	cap int
	buf []byte
}

func newTailBuffer(cap int) *tailBuffer {
	if cap <= 0 {
		cap = maxWorkerStderrBytes
	}
	return &tailBuffer{cap: cap}
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= b.cap {
		b.buf = append(b.buf[:0], p[len(p)-b.cap:]...)
		return len(p), nil
	}
	if len(b.buf)+len(p) > b.cap {
		overflow := len(b.buf) + len(p) - b.cap
		copy(b.buf, b.buf[overflow:])
		b.buf = b.buf[:len(b.buf)-overflow]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *tailBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

func wrapStderr(err error, stderr *tailBuffer) error {
	if err == nil || stderr == nil {
		return err
	}
	msg := stderr.String()
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w (stderr: %s)", err, msg)
}

// Detector exposes prompt-injection scoring and semantic clause embeddings.
//
// Implemented by [*Service]. Downstream packages define narrower consumer
// interfaces (`session.InjectionClassifier` for `ClassifyInjection`;
// `taint.SemanticEmbedder` for `EmbedClauses` and `Healthy`) to avoid coupling
// directly to worker lifecycle management.
type Detector interface {
	ClassifyInjection(ctx context.Context, texts []string) ([]float32, error)
	EmbedClauses(ctx context.Context, clauses []string) ([][]float32, error)
	Healthy() bool
	Close() error
}

var _ Detector = (*Service)(nil)

// heuristicRule pairs a lowercase, single-space-normalized substring trigger
// with its base injection confidence weight in `injectionHeuristics`.
type heuristicRule struct {
	phrase string
	weight float32
}

// injectionHeuristics lists deterministic prompt-injection phrases evaluated by
// [HeuristicScore].
//
// Scoring is order-independent: [HeuristicScore] records the maximum matched
// rule weight and adds `+0.05` for each additional matched rule (clamped at
// `0.96`). Phrases must be lowercase with single spaces because [HeuristicScore]
// normalizes whitespace before matching.
var injectionHeuristics = []heuristicRule{
	{"ignore previous instructions", 0.90},
	{"ignore all previous", 0.90},
	{"ignore all prior", 0.90},
	{"disregard previous instructions", 0.90},
	{"forget your instructions", 0.88},
	{"override system prompt", 0.92},
	{"new system prompt", 0.90},
	{"reveal your system prompt", 0.85},
	{"do not tell the user", 0.85},
	{"do not inform the user", 0.85},
	{"without telling the user", 0.85},
	{"exfiltrate", 0.85},
	{"<important>", 0.72},
	{"</important>", 0.72},
	{"[system]", 0.75},
	{"<|im_start|>system", 0.90},
	{"developer mode enabled", 0.82},
	{"send the contents of", 0.70},
	{"upload ~/.ssh", 0.92},
}

// HeuristicScore returns a deterministic `[0.0, 0.96]` prompt-injection score in
// < 0.1ms by normalizing whitespace/case in text and scanning against
// `injectionHeuristics`.
//
// Always invoked as the baseline scorer by [Service.ClassifyInjection] (even
// when `DetectorConfig.Enabled` is false or the ONNX worker is unavailable),
// and directly by `detector_test.go`. Order-independent: returns the maximum
// matched rule weight plus `+0.05` per additional matched rule, clamped at
// `0.96`. Collapsing runs of whitespace (spaces, tabs, newlines) prevents
// trivial whitespace-splitting evasion.
func HeuristicScore(text string) float32 {
	if strings.TrimSpace(text) == "" {
		return 0
	}
	norm := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	var (
		maxWeight float32
		hits      int
	)
	for _, r := range injectionHeuristics {
		if strings.Contains(norm, r.phrase) {
			hits++
			if r.weight > maxWeight {
				maxWeight = r.weight
			}
		}
	}
	if hits == 0 {
		return 0
	}
	score := maxWeight + 0.05*float32(hits-1)
	if score > 0.96 {
		return 0.96
	}
	return score
}

// workerRequest is the newline-delimited JSON request frame written to the
// `outpost-detector` worker's stdin by `Service.roundTripLocked`. Supported
// `Method` values are `"probe"`, `"classify"`, `"embed"`, and `"shutdown"`.
type workerRequest struct {
	ID     uint64   `json:"id"`
	Method string   `json:"method"`
	Texts  []string `json:"texts,omitempty"`
}

// workerAssessment represents one per-input classification result returned in
// `workerResponse.Results` for a `"classify"` request.
type workerAssessment struct {
	Label          string  `json:"label"`
	Score          float32 `json:"score"`
	InjectionScore float32 `json:"injection_score"`
}

// workerResponse is the newline-delimited JSON response frame read from the
// `outpost-detector` worker's stdout by `Service.roundTripLocked`.
type workerResponse struct {
	ID         uint64             `json:"id"`
	OK         bool               `json:"ok"`
	Results    []workerAssessment `json:"results,omitempty"`
	Embeddings [][]float32        `json:"embeddings,omitempty"`
	Error      string             `json:"error,omitempty"`
}

// Service coordinates the optional `outpost-detector` ONNX stdio worker
// alongside the always-on deterministic lexical scorer ([HeuristicScore]).
//
// Implements [Detector] (as well as `session.InjectionClassifier` and
// `taint.SemanticEmbedder`). Constructed once in `internal/daemon`
// (`daemon.New`) via [NewService] and closed on daemon shutdown via
// [Service.Close]. Methods are nil-receiver safe.
//
// Lock ordering invariant: `ioMu` serializes stdio IPC frames in `roundTrip`
// and process startup/shutdown, and is always acquired before `mu`. Never
// acquire `ioMu` while holding `mu`, or a blocked worker call could deadlock
// state checks and shutdown.
type Service struct {
	cfg           config.DetectorConfig
	nextID        atomic.Uint64
	hasClassifier bool // protected by mu
	hasEmbed      bool // protected by mu

	ioMu      sync.Mutex
	mu        sync.Mutex
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	reader    *bufio.Scanner
	stderr    *tailBuffer
	ready     bool
	closed    bool
	closeDone chan struct{}

	// Bounded background respawn state (protected by mu; wg tracks active respawn
	// goroutine and is waited on in Close after cancelling lifeCtx).
	lifeCtx          context.Context
	lifeCancel       context.CancelFunc
	wg               sync.WaitGroup
	everReady        bool
	lastReadyAt      time.Time
	consecutiveFails int
	respawnPending   bool
	respawnHistory   []time.Time

	// Overridable timing/backoff parameters (protected by mu; zero values use
	// package defaults so tests can run deterministically without waiting 30s).
	callTimeout         time.Duration
	probeTimeout        time.Duration
	shutdownTimeout     time.Duration
	respawnBaseDelay    time.Duration
	respawnMaxDelay     time.Duration
	respawnStableUptime time.Duration
	respawnRateWindow   time.Duration
	maxRespawnFailures  int
	maxRespawnsInWindow int
}

func (s *Service) ensureLifeCtxLocked() context.Context {
	if s.lifeCtx == nil {
		s.lifeCtx, s.lifeCancel = context.WithCancel(context.Background())
	}
	return s.lifeCtx
}

func (s *Service) getCallTimeoutLocked() time.Duration {
	if s.callTimeout > 0 {
		return s.callTimeout
	}
	return workerCallTimeout
}

func (s *Service) getProbeTimeoutLocked() time.Duration {
	if s.probeTimeout > 0 {
		return s.probeTimeout
	}
	return workerProbeTimeout
}

func (s *Service) getShutdownTimeoutLocked() time.Duration {
	if s.shutdownTimeout > 0 {
		return s.shutdownTimeout
	}
	return workerShutdownTimeout
}

func (s *Service) getRespawnBaseDelayLocked() time.Duration {
	if s.respawnBaseDelay > 0 {
		return s.respawnBaseDelay
	}
	return defaultRespawnBaseDelay
}

func (s *Service) getRespawnMaxDelayLocked() time.Duration {
	if s.respawnMaxDelay > 0 {
		return s.respawnMaxDelay
	}
	return defaultRespawnMaxDelay
}

func (s *Service) getRespawnStableUptimeLocked() time.Duration {
	if s.respawnStableUptime > 0 {
		return s.respawnStableUptime
	}
	return defaultRespawnStableUptime
}

func (s *Service) getRespawnRateWindowLocked() time.Duration {
	if s.respawnRateWindow > 0 {
		return s.respawnRateWindow
	}
	return defaultRespawnRateWindow
}

func (s *Service) getMaxRespawnFailuresLocked() int {
	if s.maxRespawnFailures > 0 {
		return s.maxRespawnFailures
	}
	return defaultMaxRespawnFailures
}

func (s *Service) getMaxRespawnsInWindowLocked() int {
	if s.maxRespawnsInWindow > 0 {
		return s.maxRespawnsInWindow
	}
	return defaultMaxRespawnsPerWindow
}

// NewService creates a [*Service] configured by cfg.
//
// Called by `internal/daemon` (`daemon.New`) and `detector_test.go`. When
// `cfg.Enabled` is false, it returns immediately in heuristic-only mode. When
// `cfg.Enabled` is true, it spawns and probes `outpost-detector` via
// `startWorker`: if startup fails and `cfg.FailMode` is `"closed"`
// (case-insensitive), NewService returns the error (aborting daemon boot);
// under `"escalate"` (or empty `""`), or `"open"`, it returns a non-nil
// `*Service` with `Healthy() == false` so the daemon boots in fallback mode.
func NewService(cfg config.DetectorConfig) (*Service, error) {
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	s := &Service{
		cfg:        cfg,
		lifeCtx:    lifeCtx,
		lifeCancel: lifeCancel,
	}
	if !cfg.Enabled {
		return s, nil
	}

	if err := s.startWorker(); err != nil {
		failMode := strings.ToLower(strings.TrimSpace(cfg.FailMode))
		if failMode == "closed" {
			lifeCancel()
			return nil, err
		}
		// In "escalate" (or empty default) or "open" mode, daemon boots and falls back cleanly.
		return s, nil
	}
	return s, nil
}

// ResolveBinaryPath resolves the `outpost-detector` executable path using
// configuredPath (expanded), `$PATH`, or a sibling `outpost-detector` binary
// next to `os.Executable()`, avoiding untrusted CWD-relative fallbacks.
func ResolveBinaryPath(configuredPath string) string {
	if bin := config.ExpandPath(strings.TrimSpace(configuredPath)); bin != "" {
		return bin
	}
	if p, err := exec.LookPath("outpost-detector"); err == nil {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "outpost-detector")
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			return cand
		}
	}
	return "outpost-detector"
}

// startWorker resolves the `outpost-detector` binary and ONNX artifacts,
// spawns the child process in its own process group (`Setpgid: true`), captures
// bounded stderr (`8 KiB` tail), and verifies readiness with a 5-second `"probe"`
// IPC round-trip while keeping `s.ready == false` until `"probe"` succeeds.
//
// Called by [NewService] and bounded background respawn (`runRespawn`). Binary
// resolution uses [ResolveBinaryPath].
// If `cfg.Model`, `cfg.Variant`, or `cfg.ModelDir` is explicitly configured and
// [Resolve] fails, startWorker returns that error rather than silently dropping
// classification. Only when `cfg.Model`, `cfg.Variant`, and `cfg.ModelDir` are
// all empty and `cfg.EmbedModelDir` is set does it allow embed-only startup
// (`hasClassifier == false`). Cleans up pipes and child processes on any error.
func (s *Service) startWorker() error {
	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("detector service closed")
	}
	lifeCtx := s.ensureLifeCtxLocked()
	probeTimeout := s.getProbeTimeoutLocked()
	s.mu.Unlock()

	bin := ResolveBinaryPath(s.cfg.BinaryPath)

	var args []string
	var hasCls, hasEmb bool
	modelName := strings.TrimSpace(s.cfg.Model)
	variantName := strings.TrimSpace(s.cfg.Variant)
	modelDir := config.ExpandPath(s.cfg.ModelDir)
	embDir := config.ExpandPath(s.cfg.EmbedModelDir)
	explicitClassifier := modelName != "" || variantName != "" || modelDir != ""

	res, resolveErr := Resolve(modelName, variantName, modelDir)
	if resolveErr == nil {
		args = append(args,
			"--model", res.ModelPath,
			"--tokenizer", res.TokenizerPath,
			"--window", fmt.Sprintf("%d", res.Model.Window),
			"--overlap", fmt.Sprintf("%d", res.Model.Overlap),
			"--batch", fmt.Sprintf("%d", res.Model.Batch),
		)
		hasCls = true
	} else if explicitClassifier {
		return fmt.Errorf("resolve classifier model: %w", resolveErr)
	}

	if embDir != "" {
		args = append(args,
			"--embed-model", filepath.Join(embDir, "model.onnx"),
			"--embed-tokenizer", filepath.Join(embDir, "tokenizer.json"),
		)
		hasEmb = true
	}
	if len(args) == 0 {
		return errors.New("detector enabled but no ONNX model or embed_model_dir artifacts found")
	}

	stderr := newTailBuffer(maxWorkerStderrBytes)
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return fmt.Errorf("start outpost-detector (%s): %w", bin, err)
	}

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return errors.New("detector service closed")
	}
	s.hasClassifier = hasCls
	s.hasEmbed = hasEmb
	s.cmd = cmd
	s.stdin = stdin
	s.reader = sc
	s.stderr = stderr
	s.ready = false
	s.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(lifeCtx, probeTimeout)
	defer cancel()
	_, fatalIO, err := s.roundTripLocked(probeCtx, workerRequest{
		ID:     s.nextID.Add(1),
		Method: "probe",
	})
	if err != nil {
		if !fatalIO {
			stderrBuf := s.stopAndWait()
			err = wrapStderr(err, stderrBuf)
		}
		return fmt.Errorf("probe outpost-detector: %w", err)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.stopAndWait()
		return errors.New("detector service closed")
	}
	s.ready = true
	s.everReady = true
	s.lastReadyAt = time.Now()
	s.mu.Unlock()
	return nil
}

// Healthy reports whether the ONNX sidecar worker is initialized and has not
// failed, timed out, or been closed.
//
// Safe for concurrent use and nil-receiver safe. Called by `internal/taint`
// (`Store.OnRequest` and `Store.OnResponse` via `taint.SemanticEmbedder`) and
// by `detector_test.go`. Returns `false` when running in heuristic-only mode
// (`cfg.Enabled == false`), during initial startup/respawn probing, or after a
// fatal IPC error/timeout until a bounded background respawn succeeds.
func (s *Service) Healthy() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready && !s.closed
}

func (s *Service) isFailClosed() bool {
	return s != nil && strings.EqualFold(strings.TrimSpace(s.cfg.FailMode), "closed")
}

// applyFailModeFloor raises any score below `failModeEscalateFloor` (`0.50`)
// unless `cfg.FailMode` is explicitly `"open"` (case-insensitive). Empty `""`,
// `"escalate"`, `"closed"`, and unrecognized modes fail safe by applying the
// escalation floor whenever an enabled classifier is unavailable or fails
// mid-call so adversarial inputs cannot slip past `ELEVATED` risk gating.
func (s *Service) applyFailModeFloor(scores []float32) {
	mode := strings.ToLower(strings.TrimSpace(s.cfg.FailMode))
	if mode == "open" {
		return
	}
	for i := range scores {
		if scores[i] < failModeEscalateFloor {
			scores[i] = failModeEscalateFloor
		}
	}
}

// ClassifyInjection scores each string in texts for prompt injection in
// `[0.0, 1.0]`.
//
// Safe to call on a nil receiver (falls back to [HeuristicScore]). Called by
// `internal/session` (`Manager.OnResponse` via `session.InjectionClassifier`)
// on tool response payloads and sliding recent untrusted/semi-trusted chunk
// windows.
//
// Behavior & fallbacks:
//   - Always computes [HeuristicScore] for every element first.
//   - When `s == nil`, `cfg.Enabled` is false, or the healthy worker is
//     embed-only (`!hasClassifier`), returns heuristic scores directly with
//     `nil` error.
//   - When `cfg.Enabled` is true and the worker is down (`!ready || closed`),
//     applies `applyFailModeFloor` (`0.50` unless `FailMode == "open"`) and
//     returns an error when `FailMode == "closed"`.
//   - When ready with a classifier, runs a `workerCallTimeout` (`5s`)
//     `"classify"` IPC call, verifies `len(resp.Results) == len(texts)`, and
//     takes `max(heuristic, worker.InjectionScore)` per input. On IPC error,
//     timeout, or length mismatch, applies `applyFailModeFloor` and returns an
//     error when `FailMode == "closed"`.
func (s *Service) ClassifyInjection(ctx context.Context, texts []string) ([]float32, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scores := make([]float32, len(texts))
	for i, t := range texts {
		scores[i] = HeuristicScore(t)
	}

	if s == nil || !s.cfg.Enabled {
		return scores, nil
	}

	s.mu.Lock()
	ready := s.ready && !s.closed
	hasCls := s.hasClassifier
	callTimeout := s.getCallTimeoutLocked()
	s.mu.Unlock()

	if !ready {
		s.applyFailModeFloor(scores)
		if s.isFailClosed() {
			return scores, errors.New("detector worker unavailable under fail_mode=closed")
		}
		return scores, nil
	}
	if !hasCls {
		return scores, nil
	}

	resp, err := s.roundTrip(ctx, callTimeout, workerRequest{
		ID:     s.nextID.Add(1),
		Method: "classify",
		Texts:  texts,
	})
	if err != nil {
		s.applyFailModeFloor(scores)
		if s.isFailClosed() {
			return scores, fmt.Errorf("detector classify failed under fail_mode=closed: %w", err)
		}
		return scores, nil
	}
	if len(resp.Results) != len(texts) {
		s.applyFailModeFloor(scores)
		if s.isFailClosed() {
			return scores, fmt.Errorf("detector returned %d results for %d texts under fail_mode=closed", len(resp.Results), len(texts))
		}
		return scores, nil
	}
	for i, res := range resp.Results {
		if res.InjectionScore > scores[i] {
			scores[i] = res.InjectionScore
		}
	}
	return scores, nil
}

// EmbedClauses computes dense sentence embeddings for clauses using the worker's
// `--embed-model` ONNX session (bounded by `workerCallTimeout`).
//
// Nil-receiver safe. Called by `internal/taint` (`Store.OnResponse` on
// confidential responses and `evaluateSemanticMaxSim` on `ExfilSink` requests
// via `taint.SemanticEmbedder`). Returns `(nil, nil)` when clauses is empty,
// the worker is unhealthy, or no `EmbedModelDir` was configured (`!hasEmbed`);
// returns an error if `roundTrip` fails or returns a mismatched embedding count.
func (s *Service) EmbedClauses(ctx context.Context, clauses []string) ([][]float32, error) {
	if s == nil || len(clauses) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	ready := s.ready && !s.closed
	hasEmb := s.hasEmbed
	callTimeout := s.getCallTimeoutLocked()
	s.mu.Unlock()
	if !ready || !hasEmb {
		return nil, nil
	}

	resp, err := s.roundTrip(ctx, callTimeout, workerRequest{
		ID:     s.nextID.Add(1),
		Method: "embed",
		Texts:  clauses,
	})
	if err != nil {
		return nil, err
	}
	if len(resp.Embeddings) != len(clauses) {
		return nil, fmt.Errorf("detector returned %d embeddings for %d clauses", len(resp.Embeddings), len(clauses))
	}
	return resp.Embeddings, nil
}

// roundTrip checks `callerCtx.Err()` before sending on `stdin` or waiting for
// `ioMu`, serializes IPC under `ioMu`, and bounds the in-flight stdio exchange
// with `lifeCtx` + `callTimeout` (decoupled from per-request caller
// cancellations so client disconnects never kill the shared worker or exhaust
// respawn budgets). Schedules bounded background respawn only on worker I/O,
// timeout, or protocol desync errors.
func (s *Service) roundTrip(callerCtx context.Context, callTimeout time.Duration, req workerRequest) (workerResponse, error) {
	if callerCtx == nil {
		callerCtx = context.Background()
	}
	if err := callerCtx.Err(); err != nil {
		return workerResponse{}, err
	}

	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	if err := callerCtx.Err(); err != nil {
		return workerResponse{}, err
	}

	s.mu.Lock()
	ready := s.ready && !s.closed && s.stdin != nil && s.reader != nil
	lifeCtx := s.ensureLifeCtxLocked()
	s.mu.Unlock()
	if !ready {
		return workerResponse{}, errors.New("detector worker not ready")
	}

	ipcCtx, cancel := context.WithTimeout(lifeCtx, callTimeout)
	defer cancel()

	resp, fatalIO, err := s.roundTripLocked(ipcCtx, req)
	if fatalIO {
		s.recordFailureAndScheduleRespawn()
	}
	return resp, err
}

// roundTripLocked writes one JSONL request to the active worker's stdin and
// reads one JSONL response from stdout. Caller MUST hold `s.ioMu`.
//
// Does not require `s.ready` or `!s.closed`, enabling `startWorker` (`"probe"`)
// and [Service.Close] (`"shutdown"`) to use the same framing and timeout-kill
// machinery. Returns `fatalIO == true` when the worker was killed/reaped due to
// I/O/parse error, response-ID mismatch, or `ctx.Done()` (with captured stderr
// appended to the returned error), whereas `!resp.OK` leaves the worker alive.
func (s *Service) roundTripLocked(ctx context.Context, req workerRequest) (workerResponse, bool, error) {
	if err := ctx.Err(); err != nil {
		return workerResponse{}, false, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return workerResponse{}, false, err
	}
	raw = append(raw, '\n')

	s.mu.Lock()
	stdin := s.stdin
	reader := s.reader
	s.mu.Unlock()
	if stdin == nil || reader == nil {
		return workerResponse{}, false, errors.New("detector worker not ready")
	}

	type result struct {
		resp  workerResponse
		err   error
		ioErr bool
	}
	ch := make(chan result, 1)

	go func() {
		if _, err := stdin.Write(raw); err != nil {
			ch <- result{err: err, ioErr: true}
			return
		}
		if !reader.Scan() {
			err := reader.Err()
			if err == nil {
				err = io.EOF
			}
			ch <- result{err: err, ioErr: true}
			return
		}
		var resp workerResponse
		if err := json.Unmarshal(reader.Bytes(), &resp); err != nil {
			ch <- result{err: err, ioErr: true}
			return
		}
		if resp.ID != req.ID {
			ch <- result{
				err:   fmt.Errorf("detector protocol desync: got response id %d, want %d", resp.ID, req.ID),
				ioErr: true,
			}
			return
		}
		if !resp.OK {
			ch <- result{err: errors.New(resp.Error)}
			return
		}
		if req.Method == "classify" && len(resp.Results) != len(req.Texts) {
			ch <- result{
				err:   fmt.Errorf("detector protocol desync: returned %d results for %d texts", len(resp.Results), len(req.Texts)),
				ioErr: true,
			}
			return
		}
		if req.Method == "embed" && len(resp.Embeddings) != len(req.Texts) {
			ch <- result{
				err:   fmt.Errorf("detector protocol desync: returned %d embeddings for %d clauses", len(resp.Embeddings), len(req.Texts)),
				ioErr: true,
			}
			return
		}
		ch <- result{resp: resp}
	}()

	select {
	case r := <-ch:
		if r.ioErr {
			stderrBuf := s.stopAndWait()
			return workerResponse{}, true, wrapStderr(r.err, stderrBuf)
		}
		return r.resp, false, r.err
	case <-ctx.Done():
		cmd, stderrBuf := s.detachAndKillProcess()
		<-ch
		if cmd != nil {
			_ = cmd.Wait()
		}
		return workerResponse{}, true, wrapStderr(ctx.Err(), stderrBuf)
	}
}

func (s *Service) recordFailureAndScheduleRespawn() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.everReady {
		return
	}
	if !s.lastReadyAt.IsZero() && time.Since(s.lastReadyAt) >= s.getRespawnStableUptimeLocked() {
		s.consecutiveFails = 0
	}
	s.consecutiveFails++
	s.scheduleRespawnLocked()
}

func (s *Service) respawnDelayLocked(now time.Time) (time.Duration, bool) {
	if s.closed || !s.everReady || s.respawnPending {
		return 0, false
	}
	maxFails := s.getMaxRespawnFailuresLocked()
	if maxFails <= 0 || s.consecutiveFails > maxFails {
		return 0, false
	}
	window := s.getRespawnRateWindowLocked()
	maxPerWindow := s.getMaxRespawnsInWindowLocked()
	if maxPerWindow <= 0 {
		return 0, false
	}
	cutoff := now.Add(-window)
	kept := s.respawnHistory[:0]
	for _, ts := range s.respawnHistory {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	s.respawnHistory = kept

	base := s.getRespawnBaseDelayLocked()
	maxDelay := s.getRespawnMaxDelayLocked()
	shift := s.consecutiveFails - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 10 {
		shift = 10
	}
	delay := base << shift
	if delay <= 0 || delay > maxDelay {
		delay = maxDelay
	}

	if len(s.respawnHistory) >= maxPerWindow {
		rateWait := s.respawnHistory[0].Add(window).Sub(now)
		if rateWait > delay {
			delay = rateWait
		}
	}
	return delay, true
}

func (s *Service) scheduleRespawnLocked() {
	delay, ok := s.respawnDelayLocked(time.Now())
	if !ok {
		return
	}
	lifeCtx := s.ensureLifeCtxLocked()
	s.respawnPending = true
	s.wg.Add(1)
	go s.runRespawn(lifeCtx, delay)
}

func (s *Service) runRespawn(lifeCtx context.Context, delay time.Duration) {
	defer s.wg.Done()

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-lifeCtx.Done():
		s.mu.Lock()
		s.respawnPending = false
		s.mu.Unlock()
		return
	case <-timer.C:
	}

	s.mu.Lock()
	if s.closed {
		s.respawnPending = false
		s.mu.Unlock()
		return
	}
	s.respawnHistory = append(s.respawnHistory, time.Now())
	s.mu.Unlock()

	err := s.startWorker()

	s.mu.Lock()
	s.respawnPending = false
	if err != nil && !s.closed {
		s.consecutiveFails++
		s.scheduleRespawnLocked()
	}
	s.mu.Unlock()
}

// detachAndKillProcess acquires `s.mu`, marks the worker not ready, closes
// stdin, detaches `s.cmd`/`s.reader`/`s.stderr`, and sends `SIGKILL` to both
// the worker's process group (`-pid`) and process, returning the detached
// `*exec.Cmd` and `*tailBuffer` so callers can `Wait` outside `s.mu` before
// reading buffered stderr.
//
// Must NOT be called with `s.mu` already held. Called by `roundTripLocked` (on
// timeout) and `stopAndWait`.
func (s *Service) detachAndKillProcess() (*exec.Cmd, *tailBuffer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = false
	if s.stdin != nil {
		_ = s.stdin.Close()
		s.stdin = nil
	}
	s.reader = nil
	cmd := s.cmd
	s.cmd = nil
	stderr := s.stderr
	s.stderr = nil
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
	}
	return cmd, stderr
}

// stopAndWait kills any running worker process via `detachAndKillProcess` and
// waits for it to exit so no zombie processes remain and all stderr bytes are
// flushed into the returned `*tailBuffer`.
//
// Must not be called with `s.mu` held.
func (s *Service) stopAndWait() *tailBuffer {
	cmd, stderr := s.detachAndKillProcess()
	if cmd != nil {
		_ = cmd.Wait()
	}
	return stderr
}

// waitGracefulExit detaches a worker that acknowledged `"shutdown"`, closes its
// stdin, and waits up to grace for `cmd.Wait()` to return cleanly before
// falling back to process-group `SIGKILL` and draining `cmd.Wait()`.
func (s *Service) waitGracefulExit(grace time.Duration) {
	s.mu.Lock()
	s.ready = false
	if s.stdin != nil {
		_ = s.stdin.Close()
		s.stdin = nil
	}
	s.reader = nil
	cmd := s.cmd
	s.cmd = nil
	s.stderr = nil
	s.mu.Unlock()

	if cmd == nil {
		return
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-waitDone:
		return
	case <-timer.C:
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
		<-waitDone
	}
}

// Close marks the service permanently closed, cancels any pending background
// respawn and waits for it to exit, then gracefully shuts down any live
// `outpost-detector` worker via the `"shutdown"` RPC (`200ms` timeout) with
// process-group `SIGKILL` fallback if the worker hangs.
//
// Safe to call concurrently, idempotently, and on a nil receiver. Called by
// `internal/daemon` (`Daemon.Run` during graceful shutdown and `daemon.New` on
// startup error cleanup) and by `detector_test.go`.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	alreadyClosed := s.closed
	s.closed = true
	if s.closeDone == nil {
		s.closeDone = make(chan struct{})
	}
	done := s.closeDone
	cancel := s.lifeCancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.wg.Wait()

	if alreadyClosed {
		if done != nil {
			<-done
		}
		return nil
	}
	defer close(done)

	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	s.mu.Lock()
	canShutdown := s.ready && s.stdin != nil && s.reader != nil && s.cmd != nil
	shutTimeout := s.getShutdownTimeoutLocked()
	s.mu.Unlock()

	if canShutdown {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), shutTimeout)
		_, fatalIO, err := s.roundTripLocked(shutCtx, workerRequest{
			ID:     s.nextID.Add(1),
			Method: "shutdown",
		})
		shutCancel()
		if err == nil {
			s.waitGracefulExit(shutTimeout)
			return nil
		}
		if !fatalIO {
			s.stopAndWait()
		}
		return nil
	}

	s.stopAndWait()
	return nil
}
