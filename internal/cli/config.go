package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/preflight"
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
			p := config.ExpandPath(strings.TrimSpace(GlobalOpts.ConfigPath))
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
			cfg, err := config.Load(strings.TrimSpace(GlobalOpts.ConfigPath))
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), cfg)
			}
			raw, err := yaml.Marshal(cfg)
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
			origCfg, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			origBytes, err := os.ReadFile(target)
			if err != nil {
				return fmt.Errorf("read config: %w", err)
			}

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

			editedCfg, err := config.Load(tmpPath)
			if err != nil {
				return fmt.Errorf("edited config rejected (original unchanged): %w", err)
			}
			if editedCfg.Security.StrictAuditBoot {
				before := preflight.CheckConfig(origCfg)
				added := newCriticalFindings(before, preflight.CheckConfig(editedCfg))
				if len(added) > 0 {
					return formatCriticalFindingsError(
						"edited config rejected under strict_audit_boot (original unchanged)",
						added,
					)
				}
			}

			// Guard against concurrent mutations and preserve user comments.
			if err := config.WithLock(cfgPath, func() error {
				curBytes, readErr := os.ReadFile(target)
				if readErr != nil {
					return fmt.Errorf("re-read config before save: %w", readErr)
				}
				if !bytes.Equal(curBytes, origBytes) {
					return errors.New(
						"config file changed on disk while editor was open " +
							"(refusing to overwrite concurrent changes)",
					)
				}
				return writeAtomicRawBytes(target, editedBytes)
			}); err != nil {
				return err
			}

			reloaded := false
			if !noReload {
				var reloadErr error
				reloaded, reloadErr = tryReloadDaemon(cmd)
				if reloadErr != nil {
					return fmt.Errorf("config saved, but live reload failed: %w", reloadErr)
				}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "updated",
					"changed":  true,
					"reloaded": reloaded,
				})
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Updated %s\n", target); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, reloaded)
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
// permissions (preserving comments) and syncs both the temp file and directory.
func writeAtomicRawBytes(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".outpost-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("rename temp config: %w", err)
	}
	cleanup = false
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}
