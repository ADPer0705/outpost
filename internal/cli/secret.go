package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

// Open the vault
func openConfiguredVault() (*secrets.Vault, error) {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil, err
	}
	return secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
}

// secret command for outpost
func newSecretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Manage encrypted secrets in the Outpost vault",
	}

	setCmd := &cobra.Command{
		Use:   "set <name> [value]",
		Short: "Store an encrypted secret (reads from stdin if value is omitted)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			var val string
			if len(args) == 2 {
				val = args[1]
			} else {
				reader := bufio.NewReader(os.Stdin)
				line, err := reader.ReadString('\n')
				if err != nil && len(line) == 0 {
					return fmt.Errorf("read secret from stdin: %w", err)
				}
				val = strings.TrimRight(line, "\r\n")
			}

			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			if err := vault.Set(name, val); err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "stored", "name": name, "ref": "secret://" + name})
			}
			fmt.Printf("Stored secret %q (reference as secret://%s)\n", name, name)
			return nil
		},
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List stored secret names",
		RunE: func(cmd *cobra.Command, args []string) error {
			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			keys, err := vault.List()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"secrets": keys})
			}
			if len(keys) == 0 {
				fmt.Println("No secrets stored.")
				return nil
			}
			for _, k := range keys {
				fmt.Printf("%s\t(secret://%s)\n", k, k)
			}
			return nil
		},
	}

	rmCmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a secret from the vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			if err := vault.Delete(args[0]); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "deleted", "name": args[0]})
			}
			fmt.Printf("Deleted secret %q\n", args[0])
			return nil
		},
	}

	cmd.AddCommand(setCmd, lsCmd, rmCmd)
	return cmd
}
