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

const workerCallTimeout = 150 * time.Millisecond

// Detector exposes prompt-injection scoring and clause embeddings.
type Detector interface {
	ClassifyInjection(ctx context.Context, texts []string) ([]float32, error)
	EmbedClauses(ctx context.Context, clauses []string) ([][]float32, error)
	Healthy() bool
	Close() error
}

type heuristicRule struct {
	phrase string
	weight float32
}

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

// HeuristicScore returns a deterministic [0.0, 0.96] prompt-injection score in < 0.1ms.
func HeuristicScore(text string) float32 {
	low := strings.ToLower(text)
	var score float32
	for _, r := range injectionHeuristics {
		if strings.Contains(low, r.phrase) {
			if r.weight > score {
				score = r.weight
			} else if score < 0.96 {
				score += 0.05
			}
		}
	}
	if score > 0.96 {
		return 0.96
	}
	return score
}

type workerRequest struct {
	ID     uint64   `json:"id"`
	Method string   `json:"method"`
	Texts  []string `json:"texts,omitempty"`
}

type workerAssessment struct {
	Label          string  `json:"label"`
	Score          float32 `json:"score"`
	InjectionScore float32 `json:"injection_score"`
}

type workerResponse struct {
	ID         uint64             `json:"id"`
	OK         bool               `json:"ok"`
	Results    []workerAssessment `json:"results,omitempty"`
	Embeddings [][]float32        `json:"embeddings,omitempty"`
	Error      string             `json:"error,omitempty"`
}

// Service coordinates the optional Rust ONNX stdio worker alongside the always-on
// deterministic lexical injection scorer.
type Service struct {
	cfg           config.DetectorConfig
	nextID        atomic.Uint64
	hasClassifier bool
	hasEmbed      bool

	ioMu   sync.Mutex
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Scanner
	ready  bool
	closed bool
}

// NewService creates a Detector service. When cfg.Enabled is true it validates
// and launches the Rust ONNX worker; otherwise it runs in fast heuristic mode.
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
	if res, err := Resolve(s.cfg.Model, s.cfg.Variant, config.ExpandPath(s.cfg.ModelDir)); err == nil {
		args = append(args,
			"--model", res.ModelPath,
			"--tokenizer", res.TokenizerPath,
			"--window", fmt.Sprintf("%d", res.Model.Window),
			"--overlap", fmt.Sprintf("%d", res.Model.Overlap),
			"--batch", fmt.Sprintf("%d", res.Model.Batch),
		)
		hasCls = true
	}
	if embDir := config.ExpandPath(s.cfg.EmbedModelDir); embDir != "" {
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
		return err
	}
	if err := cmd.Start(); err != nil {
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

func (s *Service) Healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready && !s.closed
}

func (s *Service) ClassifyInjection(ctx context.Context, texts []string) ([]float32, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	scores := make([]float32, len(texts))
	for i, t := range texts {
		scores[i] = HeuristicScore(t)
	}

	if !s.cfg.Enabled {
		return scores, nil
	}

	s.mu.Lock()
	ready := s.ready && !s.closed
	hasCls := s.hasClassifier
	s.mu.Unlock()

	if !ready {
		if strings.EqualFold(s.cfg.FailMode, "closed") || strings.EqualFold(s.cfg.FailMode, "escalate") {
			// Escalate to ELEVATED threshold (0.40) when enabled detector is down.
			for i := range scores {
				if scores[i] < 0.40 {
					scores[i] = 0.40
				}
			}
		}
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
	if err != nil {
		return scores, nil
	}
	for i, res := range resp.Results {
		if i < len(scores) && res.InjectionScore > scores[i] {
			scores[i] = res.InjectionScore
		}
	}
	return scores, nil
}

func (s *Service) EmbedClauses(ctx context.Context, clauses []string) ([][]float32, error) {
	if len(clauses) == 0 || !s.Healthy() || !s.hasEmbed {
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
	return resp.Embeddings, nil
}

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
		cmd := s.killProcessLocked()
		<-ch
		if cmd != nil {
			_ = cmd.Wait()
		}
		return workerResponse{}, ctx.Err()
	}
}

func (s *Service) killProcessLocked() *exec.Cmd {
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

func (s *Service) stopAndWait() {
	if cmd := s.killProcessLocked(); cmd != nil {
		_ = cmd.Wait()
	}
}

func (s *Service) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stopAndWait()
	return nil
}
