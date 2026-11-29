package detector

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

// workerCallTimeout bounds each runtime `"classify"` or `"embed"` stdio IPC
// round-trip in [Service.ClassifyInjection] and [Service.EmbedClauses] so a
// stalled ONNX worker is killed promptly rather than blocking tool calls.
// Startup `"probe"` uses a longer 5-second timeout in `startWorker`.
const workerCallTimeout = 150 * time.Millisecond

// failModeEscalateFloor is the minimum injection score applied when
// `DetectorConfig.Enabled` is true, `FailMode` is `"closed"` or `"escalate"`,
// and the ONNX classifier is unavailable or fails mid-call. It reaches
// `internal/session`'s `ELEVATED` risk tier threshold (`0.40`).
const failModeEscalateFloor float32 = 0.40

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
// `outpost-detector` worker's stdin by `Service.roundTrip`. Supported `Method`
// values are `"probe"`, `"classify"`, and `"embed"`.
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
// `outpost-detector` worker's stdout by `Service.roundTrip`.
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
// and is acquired before `mu`. Never acquire `ioMu` while holding `mu`, or a
// blocked worker call could deadlock state checks and shutdown.
type Service struct {
	cfg           config.DetectorConfig
	nextID        atomic.Uint64
	hasClassifier bool // protected by mu
	hasEmbed      bool // protected by mu

	ioMu   sync.Mutex
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Scanner
	ready  bool
	closed bool
}

// NewService creates a [*Service] configured by cfg.
//
// Called by `internal/daemon` (`daemon.New`) and `detector_test.go`. When
// `cfg.Enabled` is false, it returns immediately in heuristic-only mode. When
// `cfg.Enabled` is true, it spawns and probes `outpost-detector` via
// `startWorker`: if startup fails and `cfg.FailMode` is `"closed"`
// (case-insensitive), NewService returns the error (aborting daemon boot);
// under `"escalate"` or `"open"` (or empty), it returns a non-nil `*Service`
// with `Healthy() == false` so the daemon boots in fallback mode.
func NewService(cfg config.DetectorConfig) (*Service, error) {
	s := &Service{cfg: cfg}
	if !cfg.Enabled {
		return s, nil
	}

	if err := s.startWorker(); err != nil {
		failMode := strings.ToLower(strings.TrimSpace(cfg.FailMode))
		if failMode == "closed" {
			return nil, err
		}
		// In "escalate" or "open" mode, daemon boots and falls back cleanly.
		return s, nil
	}
	return s, nil
}

// startWorker resolves the `outpost-detector` binary and ONNX artifacts,
// spawns the child process in its own process group (`Setpgid: true`), and
// verifies readiness with a 5-second `"probe"` IPC round-trip.
//
// Called exclusively by [NewService] when `cfg.Enabled` is true. Binary
// resolution checks `config.ExpandPath(cfg.BinaryPath)`, then `PATH`
// (`"outpost-detector"`), then `./detector/target/release/outpost-detector`.
// If `cfg.Model` or `cfg.ModelDir` is explicitly configured and [Resolve]
// fails, startWorker returns that error rather than silently dropping
// classification. Only when both `cfg.Model` and `cfg.ModelDir` are empty and
// `cfg.EmbedModelDir` is set does it allow embed-only startup
// (`hasClassifier == false`). Cleans up pipes and child processes on any error.
func (s *Service) startWorker() error {
	bin := config.ExpandPath(s.cfg.BinaryPath)
	if bin == "" {
		if p, err := exec.LookPath("outpost-detector"); err == nil {
			bin = p
		} else {
			bin = filepath.Join(".", "detector", "target", "release", "outpost-detector")
		}
	}

	var args []string
	var hasCls, hasEmb bool
	modelDir := config.ExpandPath(s.cfg.ModelDir)
	embDir := config.ExpandPath(s.cfg.EmbedModelDir)
	explicitClassifier := strings.TrimSpace(s.cfg.Model) != "" || modelDir != ""

	res, resolveErr := Resolve(s.cfg.Model, s.cfg.Variant, modelDir)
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

	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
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
	s.hasClassifier = hasCls
	s.hasEmbed = hasEmb
	s.cmd = cmd
	s.stdin = stdin
	s.reader = sc
	s.ready = true
	s.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.roundTrip(probeCtx, workerRequest{
		ID:     s.nextID.Add(1),
		Method: "probe",
	}); err != nil {
		s.stopAndWait()
		return fmt.Errorf("probe outpost-detector: %w", err)
	}
	return nil
}

// Healthy reports whether the ONNX sidecar worker is initialized and has not
// failed, timed out, or been closed.
//
// Safe for concurrent use and nil-receiver safe. Called by `internal/taint`
// (`Store.OnRequest` and `Store.OnResponse` via `taint.SemanticEmbedder`) and
// by `detector_test.go`. Returns `false` when running in heuristic-only mode
// (`cfg.Enabled == false`) or after any fatal IPC error/timeout.
func (s *Service) Healthy() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready && !s.closed
}

// applyFailModeFloor raises any score below `failModeEscalateFloor` (`0.40`)
// when `cfg.FailMode` is `"closed"` or `"escalate"` (case-insensitive). Used by
// [Service.ClassifyInjection] whenever an enabled classifier is unavailable or
// fails mid-call so adversarial inputs cannot slip past `ELEVATED` risk gating.
func (s *Service) applyFailModeFloor(scores []float32) {
	mode := strings.ToLower(strings.TrimSpace(s.cfg.FailMode))
	if mode != "closed" && mode != "escalate" {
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
//     applies `applyFailModeFloor` (`0.40` under `"closed"`/`"escalate"`,
//     unchanged under `"open"`).
//   - When ready with a classifier, runs a `workerCallTimeout` (`150ms`)
//     `"classify"` IPC call, verifies `len(resp.Results) == len(texts)`, and
//     takes `max(heuristic, worker.InjectionScore)` per input. On IPC error,
//     timeout, or length mismatch, applies `applyFailModeFloor` so the failing
//     call itself escalates under `"closed"`/`"escalate"` instead of silently
//     returning `0.0`.
func (s *Service) ClassifyInjection(ctx context.Context, texts []string) ([]float32, error) {
	if len(texts) == 0 {
		return nil, nil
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
	s.mu.Unlock()

	if !ready {
		s.applyFailModeFloor(scores)
		return scores, nil
	}
	if !hasCls {
		return scores, nil
	}

	callCtx, cancel := context.WithTimeout(ctx, workerCallTimeout)
	defer cancel()
	resp, err := s.roundTrip(callCtx, workerRequest{
		ID:     s.nextID.Add(1),
		Method: "classify",
		Texts:  texts,
	})
	if err != nil || len(resp.Results) != len(texts) {
		s.applyFailModeFloor(scores)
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
	s.mu.Lock()
	ready := s.ready && !s.closed
	hasEmb := s.hasEmbed
	s.mu.Unlock()
	if !ready || !hasEmb {
		return nil, nil
	}

	callCtx, cancel := context.WithTimeout(ctx, workerCallTimeout)
	defer cancel()
	resp, err := s.roundTrip(callCtx, workerRequest{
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

// roundTrip sends one JSONL request to the worker's stdin and reads one JSONL
// response from stdout under `ioMu`.
//
// Called by `startWorker` (`"probe"`), [Service.ClassifyInjection]
// (`"classify"`), and [Service.EmbedClauses] (`"embed"`). Runs the blocking
// write/scan in a goroutine so `ctx.Done()` can immediately kill the worker
// process group (`detachAndKillProcess`), unblock `reader.Scan()`, reap the
// child (`cmd.Wait()`), and return `ctx.Err()` without deadlocking. Any
// pipe/EOF/JSON error or response-ID mismatch (`r.ioErr`) also tears down the
// worker via `stopAndWait`, whereas a well-formed worker error (`!resp.OK`)
// with a matching ID leaves the worker alive.
func (s *Service) roundTrip(ctx context.Context, req workerRequest) (workerResponse, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return workerResponse{}, err
	}
	raw = append(raw, '\n')

	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	s.mu.Lock()
	if !s.ready || s.closed || s.stdin == nil || s.reader == nil {
		s.mu.Unlock()
		return workerResponse{}, errors.New("detector worker not ready")
	}
	stdin := s.stdin
	reader := s.reader
	s.mu.Unlock()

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
		ch <- result{resp: resp}
	}()

	select {
	case r := <-ch:
		if r.ioErr {
			s.stopAndWait()
		}
		return r.resp, r.err
	case <-ctx.Done():
		cmd := s.detachAndKillProcess()
		<-ch
		if cmd != nil {
			_ = cmd.Wait()
		}
		return workerResponse{}, ctx.Err()
	}
}

// detachAndKillProcess acquires `s.mu`, marks the worker not ready, closes
// stdin, detaches `s.cmd`, and sends `SIGKILL` to both the worker's process
// group (`-pid`) and process, returning the detached `*exec.Cmd` so callers can
// `Wait` outside `s.mu`.
//
// Must NOT be called with `s.mu` already held. Called by `roundTrip` (on
// timeout) and `stopAndWait`.
func (s *Service) detachAndKillProcess() *exec.Cmd {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = false
	if s.stdin != nil {
		_ = s.stdin.Close()
		s.stdin = nil
	}
	cmd := s.cmd
	s.cmd = nil
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
	}
	return cmd
}

// stopAndWait kills any running worker process via `detachAndKillProcess` and
// waits for it to exit so no zombie processes remain.
//
// Called by `startWorker` (on failed startup probe), `roundTrip` (on I/O/parse
// or protocol desync errors), and [Service.Close]. Must not be called with
// `s.mu` held.
func (s *Service) stopAndWait() {
	if cmd := s.detachAndKillProcess(); cmd != nil {
		_ = cmd.Wait()
	}
}

// Close marks the service permanently closed and terminates any running
// `outpost-detector` child process via `stopAndWait`.
//
// Safe to call concurrently, idempotently, and on a nil receiver. Called by
// `internal/daemon` (`Daemon.Close`) during graceful shutdown and by
// `detector_test.go`.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stopAndWait()
	return nil
}
