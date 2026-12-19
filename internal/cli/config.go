package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// === Commands ================================================================

// newConfigCmd builds `outpost config` (`path`, `show`, `edit`) for inspecting
// `outpost.yaml` location/contents and performing validated, visudo-style
// edits. Registered in [NewRootCmd].
func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "config",
		GroupID: "config",
		Short:   "Inspect and safely edit outpost.yaml",
	}

	cmd.AddCommand(
		newConfigPathCmd(),
		newConfigShowCmd(),
		newConfigEditCmd(),
	)
	return cmd
}

// newConfigPathCmd builds `outpost config path`, printing the expanded
// filesystem path to `outpost.yaml`.
func newConfigPathCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "path",
		Short: "Print the resolved outpost.yaml path",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p := newAdminService(cmd).ExpandedConfigPath()
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"path": p})
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), p)
			return err
		},
	}
}

// newConfigShowCmd builds `outpost config show`, validating `outpost.yaml` and
// rendering the active configuration as YAML or JSON.
func newConfigShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Validate and print the active outpost.yaml configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfgPath := strings.TrimSpace(GlobalOpts.ConfigPath)
			svc := admin.NewService(cfgPath, GlobalOpts.SocketPath, cmd != nil && cmd.Flags().Changed("socket"), "")
			snap, err := svc.GetConfig()
			if err != nil {
				return err
			}
			if snap.Config == nil {
				if _, loadErr := config.Load(cfgPath); loadErr != nil {
					return loadErr
				}
				return errors.New("failed to load config")
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), snap.Config)
			}
			raw, err := yaml.Marshal(snap.Config)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(raw)
			return err
		},
	}
}

// newConfigEditCmd builds `outpost config edit`, opening `outpost.yaml` in
// `$VISUAL`/`$EDITOR` via a temporary file, validating schema and
// `strict_audit_boot` findings, guarding against concurrent edits under lock,
// and reloading the daemon unless `--no-reload` is set.
func newConfigEditCmd() *cobra.Command {
	var noReload bool
	cmd := &cobra.Command{
		Use:   "edit",
		Short: "Open outpost.yaml in $EDITOR, validate before saving, and reload",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfgPath := strings.TrimSpace(GlobalOpts.ConfigPath)
			target := config.ExpandPath(cfgPath)
			if _, err := config.Load(cfgPath); err != nil {
				return err
			}
			origBytes, err := os.ReadFile(target)
			if err != nil {
				return fmt.Errorf("read config: %w", err)
			}
			origSum := sha256.Sum256(origBytes)
			origHash := hex.EncodeToString(origSum[:])

			tmpFile, err := os.CreateTemp("", "outpost-edit-*.yaml")
			if err != nil {
				return fmt.Errorf("create temp edit file: %w", err)
			}
			tmpPath := tmpFile.Name()
			defer func() { _ = os.Remove(tmpPath) }()

			if _, err := tmpFile.Write(origBytes); err != nil {
				_ = tmpFile.Close()
				return fmt.Errorf("write temp edit file: %w", err)
			}
			if err := tmpFile.Close(); err != nil {
				return fmt.Errorf("close temp edit file: %w", err)
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			editorStdout := cmd.OutOrStdout()
			if GlobalOpts.JSON {
				editorStdout = cmd.ErrOrStderr()
			}
			editorParts := resolveEditorArgs()
			editorCmd := exec.CommandContext(
				ctx,
				editorParts[0],
				append(editorParts[1:], tmpPath)...,
			)
			editorCmd.Stdin = cmd.InOrStdin()
			editorCmd.Stdout = editorStdout
			editorCmd.Stderr = cmd.ErrOrStderr()
			if err := editorCmd.Run(); err != nil {
				return fmt.Errorf(
					"editor %q failed: %w (config unchanged)",
					editorParts[0], err,
				)
			}

			editedBytes, err := os.ReadFile(tmpPath)
			if err != nil {
				return fmt.Errorf("read edited temp file: %w", err)
			}
			if bytes.Equal(origBytes, editedBytes) {
				if GlobalOpts.JSON {
					return printJSONTo(cmd.OutOrStdout(), map[string]any{
						"status":   "unchanged",
						"changed":  false,
						"reloaded": false,
					})
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No changes made.")
				return err
			}

			if _, err := config.Load(tmpPath); err != nil {
				return fmt.Errorf("edited config rejected (original unchanged): %w", err)
			}

			svc := admin.NewService(
				cfgPath,
				GlobalOpts.SocketPath,
				cmd != nil && cmd.Flags().Changed("socket"),
				"",
			)
			res, err := svc.SaveRawYAML(string(editedBytes), origHash, noReload)
			if err != nil {
				if errors.Is(err, admin.ErrConfigConflict) {
					return errors.New(
						"config file changed on disk while editor was open " +
							"(refusing to overwrite concurrent changes)",
					)
				}
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "updated",
					"changed":  true,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Updated %s\n", target); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// === Helpers =================================================================

// resolveEditorArgs returns the editor command and optional arguments from
// `$VISUAL` or `$EDITOR`, falling back to `vi`.
func resolveEditorArgs() []string {
	for _, env := range []string{"VISUAL", "EDITOR"} {
		if raw := strings.TrimSpace(os.Getenv(env)); raw != "" {
			if parts := strings.Fields(raw); len(parts) > 0 {
				return parts
			}
		}
	}
	return []string{"vi"}
}

// writeAtomicRawBytes atomically replaces target with raw YAML bytes under 0600
// permissions.
func writeAtomicRawBytes(target string, data []byte) error {
	return admin.WriteAtomicRawBytes(target, data)
}
