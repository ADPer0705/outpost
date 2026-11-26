// Initialize Outpost on a user machine
// The first command user should run
package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

func newInitCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize Outpost config, master key, and encrypted secret vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfgPath := config.ExpandPath(GlobalOpts.ConfigPath)
			cfgDir := filepath.Dir(cfgPath)

			dataHome, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			dataDir := filepath.Join(dataHome, ".local", "share", "outpost")

			if _, err := os.Stat(cfgPath); err == nil && !force {
				return fmt.Errorf("config already exists at %s (use --force to overwrite)", cfgPath)
			}

			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				return err
			}
			if err := os.MkdirAll(dataDir, 0o700); err != nil {
				return err
			}

			cfg := config.DefaultConfig(cfgDir, dataDir, GlobalOpts.SocketPath)
			keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
			vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)

			if _, err := os.Stat(keyPath); err != nil || force {
				if err := secrets.GenerateMasterKey(keyPath); err != nil {
					return fmt.Errorf("generate master key: %w", err)
				}
			}

			vault, err := secrets.OpenVault(keyPath, vaultPath)
			if err != nil {
				return err
			}
			if _, err := os.Stat(vaultPath); err != nil || force {
				if err := vault.InitEmpty(); err != nil {
					return fmt.Errorf("init vault: %w", err)
				}
			}

			if err := config.Save(cfgPath, cfg); err != nil {
				return err
			}

			auditPriv := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
			auditPub := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
			if _, err := os.Stat(auditPriv); err != nil || force {
				_ = os.Remove(auditPriv)
				if _, err := audit.LoadOrCreateSigner(auditPriv, auditPub); err != nil {
					return fmt.Errorf("generate audit signing keypair: %w", err)
				}
			}

			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{
					"status":     "initialized",
					"config":     cfgPath,
					"master_key": keyPath,
					"vault":      vaultPath,
					"audit_pub":  auditPub,
				})
			}

			fmt.Printf("Initialized Outpost:\n")
			fmt.Printf("  Config:     %s\n", cfgPath)
			fmt.Printf("  Master Key: %s (0600)\n", keyPath)
			fmt.Printf("  Vault:      %s (0600)\n", vaultPath)
			fmt.Printf("  Audit Key:  %s (0600)\n", auditPriv)
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config and keys")
	return cmd
}
