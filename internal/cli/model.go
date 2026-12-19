package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/spf13/cobra"
)

// === Types & Test Hooks ======================================================

// pullModel downloads and verifies the pinned Model2Vec detector weights. Kept
// as a package variable pointing to [detector.Pull] so unit tests in
// internal/cli can stub downloads without touching HuggingFace Hub.
var pullModel = detector.Pull

// modelStatus describes the JSON payload returned in the `models` array by
// `outpost model ls --json`.
type modelStatus struct {
	ID           string          `json:"id"`
	Repo         string          `json:"repo"`
	Revision     string          `json:"revision"`
	EmbeddingDim int             `json:"embedding_dim"`
	Installed    bool            `json:"installed"`
	Dir          string          `json:"dir,omitempty"`
	Files        []detector.File `json:"files"`
}

// === Commands ================================================================

// newModelCmd builds `outpost model` (`ls` and `pull`), inspecting local cache
// or configured model directories via [admin.Service.ModelStatus] and
// downloading SHA-256 verified weights via [pullModel] ([detector.Pull]).
// Registered in [NewRootCmd].
func newModelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "model",
		GroupID: "config",
		Short:   "Manage the pinned prompt-injection detector model",
	}
	cmd.AddCommand(newModelLsCmd(), newModelPullCmd())
	return cmd
}

// newModelLsCmd builds `outpost model ls`, reporting the pinned Model2Vec
// manifest and whether `security.detector.model_dir` (or the default local
// cache when unconfigured) holds valid artifacts.
func newModelLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "Show pinned detector model and local installation status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := resolveConfiguredModelDir(cmd); err != nil {
				return err
			}

			adminSt, err := newAdminService(cmd).ModelStatus()
			if err != nil {
				return err
			}
			st := modelStatus{
				ID:           adminSt.ID,
				Repo:         adminSt.Repo,
				Revision:     adminSt.Revision,
				EmbeddingDim: adminSt.EmbeddingDim,
				Installed:    adminSt.Installed,
				Dir:          adminSt.Dir,
				Files:        adminSt.Files,
			}
			if st.Files == nil {
				st.Files = []detector.File{}
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"models": []modelStatus{st},
				})
			}

			rev := st.Revision[:min(len(st.Revision), 12)]
			status := "not installed"
			if st.Installed {
				status = "installed"
			}
			cmd.Printf(
				"%-20s rev=%s dim=%d status=%s\n",
				st.ID,
				rev,
				st.EmbeddingDim,
				status,
			)
			if st.Installed {
				cmd.Printf("  dir=%s\n", st.Dir)
			}
			return nil
		},
	}
}

// newModelPullCmd builds `outpost model pull`, downloading and SHA-256
// verifying pinned detector weights with SIGINT/SIGTERM cancellation and
// deduplicated per-file completion progress output.
func newModelPullCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "pull",
		Short: "Download and SHA-256 verify pinned detector weights",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			svc := newAdminService(cmd)
			svc.PullModelFn = pullModel

			reported := make(map[string]bool)
			res, err := svc.PullModel(ctx, func(file string, written, total int64) {
				if GlobalOpts.JSON || total <= 0 || written != total || reported[file] {
					return
				}
				reported[file] = true
				cmd.Printf("Downloaded %s (%d bytes)\n", file, total)
			})
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "ready",
					"model":  res.Model.ID,
					"dir":    res.Dir,
				})
			}
			cmd.Printf("Verified and installed %s in %s\n", res.Model.ID, res.Dir)
			return nil
		},
	}
}

// === Helpers =================================================================

// resolveConfiguredModelDir reads `security.detector.model_dir` from
// [GlobalOpts].ConfigPath, ignoring a missing default config file while
// returning invalid YAML or explicit `--config` load failures.
func resolveConfiguredModelDir(cmd *cobra.Command) (string, error) {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err == nil {
		return config.ExpandPath(strings.TrimSpace(cfg.Security.Detector.ModelDir)), nil
	}
	if (cmd != nil && cmd.Flags().Changed("config")) || !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("load config %s: %w", GlobalOpts.ConfigPath, err)
	}
	return "", nil
}
