package cli

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/spf13/cobra"
)

// pullModel downloads and verifies a pinned ONNX detector model. Kept as a
// package variable pointing to [detector.Pull] so unit tests in `internal/cli`
// can stub model downloads without touching HuggingFace Hub.
var pullModel = detector.Pull

type modelVariantStatus struct {
	detector.Variant
	Installed bool   `json:"installed"`
	Dir       string `json:"dir,omitempty"`
}

type modelStatus struct {
	ID        string               `json:"id"`
	Repo      string               `json:"repo"`
	Revision  string               `json:"revision"`
	MaxTokens int                  `json:"max_tokens"`
	Window    int                  `json:"window"`
	Overlap   int                  `json:"overlap"`
	Batch     int                  `json:"batch"`
	Variants  []modelVariantStatus `json:"variants"`
}

// newModelsCmd builds `outpost models` (`ls` and `pull [model-id] [--variant]`),
// listing pinned prompt-injection ONNX models from [detector.ListModels],
// checking local installation via [detector.Resolve], and downloading verified
// model weights via [pullModel] ([detector.Pull]). Registered in [NewRootCmd].
func newModelsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "models",
		Short: "Manage pinned ONNX prompt-injection detector models",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List pinned ONNX models and local installation status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var configuredModelDir, configuredModelID string
			if cfg, err := config.Load(GlobalOpts.ConfigPath); err == nil && cfg != nil {
				configuredModelDir = config.ExpandPath(strings.TrimSpace(cfg.Security.Detector.ModelDir))
				configuredModelID = strings.TrimSpace(cfg.Security.Detector.Model)
				if configuredModelID == "" {
					configuredModelID = detector.DefaultModel
				}
			}

			models := detector.ListModels()
			statuses := make([]modelStatus, 0, len(models))
			for _, m := range models {
				variants := make([]modelVariantStatus, 0, len(m.Variants))
				for _, v := range m.Variants {
					vs := modelVariantStatus{Variant: v}
					if res, err := detector.Resolve(m.ID, v.Name, ""); err == nil {
						vs.Installed = true
						vs.Dir = res.Dir
					} else if configuredModelDir != "" && m.ID == configuredModelID {
						if res, err := detector.Resolve(m.ID, v.Name, configuredModelDir); err == nil {
							vs.Installed = true
							vs.Dir = res.Dir
						}
					}
					variants = append(variants, vs)
				}
				statuses = append(statuses, modelStatus{
					ID:        m.ID,
					Repo:      m.Repo,
					Revision:  m.Revision,
					MaxTokens: m.MaxTokens,
					Window:    m.Window,
					Overlap:   m.Overlap,
					Batch:     m.Batch,
					Variants:  variants,
				})
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"models": statuses})
			}
			for _, m := range statuses {
				rev := m.Revision[:min(len(m.Revision), 12)]
				cmd.Printf("%-30s rev=%s\n", m.ID, rev)
				for _, v := range m.Variants {
					status := "not installed"
					if v.Installed {
						status = "installed"
					}
					cmd.Printf("  variant=%-6s status=%s\n", v.Name, status)
				}
			}
			return nil
		},
	}

	var variant string
	pullCmd := &cobra.Command{
		Use:   "pull [model-id]",
		Short: "Download and SHA-256 verify pinned ONNX detector weights",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := detector.DefaultModel
			if len(args) == 1 {
				id = strings.TrimSpace(args[0])
				if id == "" {
					return errors.New("model id must not be empty")
				}
			}
			vName := strings.TrimSpace(variant)
			if cmd.Flags().Changed("variant") && vName == "" {
				return errors.New("variant must not be empty")
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			res, err := pullModel(ctx, id, vName, func(file string, written, total int64) {
				if !GlobalOpts.JSON && total > 0 && written == total {
					cmd.Printf("Downloaded %s (%d bytes)\n", file, total)
				}
			})
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "ready", "model": res.Model.ID, "variant": res.Variant.Name, "dir": res.Dir})
			}
			cmd.Printf("Verified and installed %s (%s) in %s\n", res.Model.ID, res.Variant.Name, res.Dir)
			return nil
		},
	}
	pullCmd.Flags().StringVar(&variant, "variant", detector.DefaultVariant, "model precision variant (fp32 | int8)")

	cmd.AddCommand(lsCmd, pullCmd)
	return cmd
}
