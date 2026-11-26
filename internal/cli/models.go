package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/spf13/cobra"
)

func newModelsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "models",
		Short: "Manage pinned ONNX prompt-injection detector models",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List pinned ONNX models and local installation status",
		RunE: func(cmd *cobra.Command, args []string) error {
			models := detector.ListModels()
			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"models": models})
			}
			for _, m := range models {
				fmt.Printf("%-30s rev=%s\n", m.ID, m.Revision[:12])
				for _, v := range m.Variants {
					_, err := detector.Resolve(m.ID, v.Name, "")
					status := "not installed"
					if err == nil {
						status = "installed"
					}
					fmt.Printf("  variant=%-6s status=%s\n", v.Name, status)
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
				id = args[0]
			}
			res, err := detector.Pull(cmd.Context(), id, variant, func(file string, written, total int64) {
				if !GlobalOpts.JSON && total > 0 && written == total {
					fmt.Printf("Verified %s (%d bytes)\n", file, total)
				}
			})
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "ready", "model": res.Model.ID, "variant": res.Variant.Name, "dir": res.Dir})
			}
			fmt.Printf("Installed %s (%s) in %s\n", res.Model.ID, res.Variant.Name, res.Dir)
			return nil
		},
	}
	pullCmd.Flags().StringVar(&variant, "variant", detector.DefaultVariant, "model precision variant (fp32 | int8)")

	cmd.AddCommand(lsCmd, pullCmd)
	return cmd
}
