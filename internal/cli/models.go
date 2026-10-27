package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ADPer0705/outpost/internal/security/models"
)

// ============================================================================
// Command group
// ============================================================================

var modelCommands = []subcommand{
	{
		name:    "pull",
		summary: "download and verify the pinned model",
		usage:   "outpost models pull [MODEL] [--variant VARIANT] [--force]",
		run:     (*App).modelsPull,
	},
}

// models manages the local prompt-injection model artifacts. Outpost never
// downloads models on its own: pulling is an explicit, verifiable action.
func (a *App) models(args []string) error {
	return a.runSubcommands("models", args, modelCommands)
}

// modelsPull downloads one model variant into the user's model cache. Every
// file is verified against the manifest and installed atomically.
func (a *App) modelsPull(args []string) error {
	fs := newFlagSet("models pull")
	variant := fs.String("variant", models.DefaultVariant, "artifact variant to install (fp32 or int8)")
	force := fs.Bool("force", false, "re-download even when cached files verify")
	modelID, err := parseAtMostOne(fs, args, "outpost models pull [MODEL] [--variant VARIANT] [--force]")
	if err != nil {
		return err
	}

	model, err := models.Lookup(modelID)
	if err != nil {
		return err
	}
	artifact, err := model.Variant(*variant)
	if err != nil {
		return err
	}
	dir, err := models.Dir(model, artifact)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(a.out, "installing %s %s into %s\n", model.ID, artifact.Name, dir)
	progress := func(file string, done, total int64) {
		if total <= 0 {
			return
		}
		if done >= total {
			fmt.Fprintf(a.out, "\r%s: installed (%s)\n", file, humanBytes(total))
			return
		}
		fmt.Fprintf(a.out, "\r%s: %d%%", file, done*100/total)
	}
	if err := models.Pull(ctx, model, artifact, *force, progress); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "%s %s is ready\n", model.ID, artifact.Name)
	return nil
}

// humanBytes renders a byte count for humans.
func humanBytes(n int64) string {
	const mib = 1 << 20
	if n < mib {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/mib)
}
