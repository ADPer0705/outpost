package admin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
)

// ModelStatus reports the pinned prompt-injection detector model manifest,
// local installation status, and configured detector settings.
type ModelStatus struct {
	ID              string          `json:"id"`
	Repo            string          `json:"repo"`
	Revision        string          `json:"revision"`
	EmbeddingDim    int             `json:"embedding_dim"`
	Installed       bool            `json:"installed"`
	Dir             string          `json:"dir,omitempty"`
	Files           []detector.File `json:"files"`
	DetectorEnabled bool            `json:"detector_enabled"`
	FailMode        string          `json:"fail_mode,omitempty"`
	ConfiguredDir   string          `json:"configured_dir,omitempty"`
}

// ModelStatus inspects outpost.yaml (if present) and local detector cache to
// report the pinned Model2Vec detector state.
func (s *Service) ModelStatus() (*ModelStatus, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	var (
		configuredDir   string
		detectorEnabled bool
		failMode        string
	)
	if strings.TrimSpace(s.ConfigPath) != "" {
		cfg, err := config.Load(s.ConfigPath)
		if err == nil {
			configuredDir = config.ExpandPath(strings.TrimSpace(cfg.Security.Detector.ModelDir))
			detectorEnabled = cfg.Security.Detector.Enabled
			failMode = cfg.Security.Detector.FailMode
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load config %s: %w", s.ConfigPath, err)
		}
	}

	m := detector.PinnedModel()
	files := m.Files
	if files == nil {
		files = []detector.File{}
	}
	st := &ModelStatus{
		ID:              m.ID,
		Repo:            m.Repo,
		Revision:        m.Revision,
		EmbeddingDim:    m.EmbeddingDim,
		Files:           files,
		DetectorEnabled: detectorEnabled,
		FailMode:        failMode,
		ConfiguredDir:   configuredDir,
	}
	if res, err := detector.Resolve(configuredDir); err == nil {
		st.Installed = true
		st.Dir = res.Dir
	}
	return st, nil
}

// PullModel downloads and SHA-256 verifies pinned detector weights using
// s.PullModelFn (defaulting to detector.Pull).
func (s *Service) PullModel(
	ctx context.Context,
	progress func(file string, written, total int64),
) (detector.Resolved, error) {
	fn := detector.Pull
	if s != nil && s.PullModelFn != nil {
		fn = s.PullModelFn
	}
	return fn(ctx, progress)
}
