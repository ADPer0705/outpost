package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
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
			if force {
				cmd.PrintErrln(
					"warning: --force will overwrite existing keys/vault and break " +
						"verification continuity with prior audit logs signed by the old key",
				)
			}

			sockPath := GlobalOpts.SocketPath
			if sockPath == "" {
				sockPath = config.DefaultSocketPath()
			}
			svc := admin.NewService(
				GlobalOpts.ConfigPath,
				sockPath,
				cmd.Flags().Changed("socket"),
				"",
			)
			res, err := svc.Init(force)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if GlobalOpts.JSON {
				return printJSONTo(out, map[string]string{
					"status":     res.Status,
					"config":     res.ConfigPath,
					"master_key": res.MasterKeyPath,
					"vault":      res.VaultPath,
					"audit_pub":  res.AuditPubPath,
				})
			}

			_, _ = fmt.Fprintf(out, "Initialized Outpost:\n")
			_, _ = fmt.Fprintf(out, "  Config:     %s\n", res.ConfigPath)
			_, _ = fmt.Fprintf(out, "  Master Key: %s (0600)\n", res.MasterKeyPath)
			_, _ = fmt.Fprintf(out, "  Vault:      %s (0600)\n", res.VaultPath)
			_, _ = fmt.Fprintf(out, "  Audit Key:  %s (0600)\n", res.AuditPrivPath)
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config and keys")
	return cmd
}

func verifyDirWritable(dir string) error {
	return admin.VerifyDirWritable(dir)
}

func needsInit(path string, force bool) (bool, error) {
	return admin.NeedsInit(path, force)
}
