package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

// newInitCmd builds `outpost init [--force]`, the first-run bootstrap command
// that:
//   - provisions `0700` configuration and data directories,
//   - generates a `0600` master key ([secrets.GenerateMasterKey]),
//   - initializes `secrets.enc` ([secrets.Vault.InitEmpty]),
//   - creates the Ed25519 audit signing keypair
//     ([audit.LoadOrCreateSigner]), and
//   - saves [config.DefaultConfig] with [GlobalOpts].SocketPath as
//     `server.admin_socket`.
//
// Registered in [NewRootCmd].
func newInitCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:     "init",
		GroupID: "getting-started",
		Short:   "Initialize Outpost config, master key, and encrypted secret vault",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// resolve config and data paths and guard against clobbering
			cfgPath := config.ExpandPath(GlobalOpts.ConfigPath)
			cfgDir := filepath.Dir(cfgPath)

			dataDir, err := config.DefaultDataDir()
			if err != nil {
				return err
			}

			if _, err := os.Stat(cfgPath); err == nil {
				if !force {
					return fmt.Errorf(
						"config already exists at %s (use --force to overwrite)",
						cfgPath,
					)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("stat config: %w", err)
			}

			// create and verify writable config and data directories
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				return err
			}
			if err := os.MkdirAll(dataDir, 0o700); err != nil {
				return err
			}
			if err := verifyDirWritable(cfgDir); err != nil {
				return fmt.Errorf("config directory %s not writable: %w", cfgDir, err)
			}
			if err := verifyDirWritable(dataDir); err != nil {
				return fmt.Errorf("data directory %s not writable: %w", dataDir, err)
			}
			if force {
				cmd.PrintErrln(
					"warning: --force will overwrite existing keys/vault and break " +
						"verification continuity with prior audit logs signed by the old key",
				)
			}

			// provision master key and encrypted secret vault
			cfg := config.DefaultConfig(cfgDir, dataDir, GlobalOpts.SocketPath)
			keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
			vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)

			initKey, err := needsInit(keyPath, force)
			if err != nil {
				return fmt.Errorf("stat master key: %w", err)
			}
			if initKey {
				if err := secrets.GenerateMasterKey(keyPath); err != nil {
					return fmt.Errorf("generate master key: %w", err)
				}
			}

			vault, err := secrets.OpenVault(keyPath, vaultPath)
			if err != nil {
				return err
			}
			initVault, err := needsInit(vaultPath, force)
			if err != nil {
				return fmt.Errorf("stat vault: %w", err)
			}
			if initVault {
				if err := vault.InitEmpty(); err != nil {
					return fmt.Errorf("init vault: %w", err)
				}
			}

			// create or load audit signing keypair before saving outpost.yaml
			auditPriv := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
			auditPub := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
			if force {
				var rmErrs []error
				err := os.Remove(auditPriv)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					rmErrs = append(
						rmErrs,
						fmt.Errorf("remove existing audit key: %w", err),
					)
				}
				err = os.Remove(auditPub)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					rmErrs = append(
						rmErrs,
						fmt.Errorf("remove existing audit public key: %w", err),
					)
				}
				if err := errors.Join(rmErrs...); err != nil {
					return err
				}
			}
			if _, err := audit.LoadOrCreateSigner(auditPriv, auditPub); err != nil {
				return fmt.Errorf("generate audit signing keypair: %w", err)
			}

			// save outpost.yaml as final commit point and render output
			if err := config.Save(cfgPath, cfg); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if GlobalOpts.JSON {
				return printJSONTo(out, map[string]string{
					"status":     "initialized",
					"config":     cfgPath,
					"master_key": keyPath,
					"vault":      vaultPath,
					"audit_pub":  auditPub,
				})
			}

			_, _ = fmt.Fprintf(out, "Initialized Outpost:\n")
			_, _ = fmt.Fprintf(out, "  Config:     %s\n", cfgPath)
			_, _ = fmt.Fprintf(out, "  Master Key: %s (0600)\n", keyPath)
			_, _ = fmt.Fprintf(out, "  Vault:      %s (0600)\n", vaultPath)
			_, _ = fmt.Fprintf(out, "  Audit Key:  %s (0600)\n", auditPriv)
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config and keys")
	return cmd
}

// =============================================================================
// Helpers
// =============================================================================

// verifyDirWritable checks that dir allows creating and removing files.
func verifyDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".outpost-write-check-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// needsInit reports whether the artifact at path should be (re)created.
// It returns true when force is set or os.Stat reports os.ErrNotExist, and
// surfaces any other stat error (such as permission denied) to the caller.
func needsInit(path string, force bool) (bool, error) {
	if force {
		return true, nil
	}
	_, err := os.Stat(path)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}
