package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

func newClientCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "Manage MCP client credentials and policy bindings",
	}

	var profile string
	addCmd := &cobra.Command{
		Use:   "add <client-id>",
		Short: "Register a client and mint a Bearer token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientID := args[0]
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			for _, c := range cfg.Auth.Clients {
				if c.ID == clientID {
					return fmt.Errorf("client %q already exists", clientID)
				}
			}

			raw := make([]byte, 24)
			if _, err := io.ReadFull(rand.Reader, raw); err != nil {
				return err
			}
			token := "op_live_" + hex.EncodeToString(raw)
			sum := sha256.Sum256([]byte(token))
			hashStr := "sha256:" + hex.EncodeToString(sum[:])

			cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
				ID:            clientID,
				TokenHash:     hashStr,
				PolicyProfile: profile,
			})
			if err := config.Save(GlobalOpts.ConfigPath, cfg); err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{
					"id":      clientID,
					"profile": profile,
					"token":   token,
				})
			}
			fmt.Printf("Client %q registered (profile: %s)\n", clientID, profile)
			fmt.Printf("Bearer Token (save now, shown once): %s\n", token)
			return nil
		},
	}
	addCmd.Flags().StringVar(&profile, "profile", "dev-standard", "policy profile to bind")

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List registered clients",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"clients": cfg.Auth.Clients})
			}
			if len(cfg.Auth.Clients) == 0 {
				fmt.Println("No clients registered.")
				return nil
			}
			for _, c := range cfg.Auth.Clients {
				fmt.Printf("%-20s profile=%s\n", c.ID, c.PolicyProfile)
			}
			return nil
		},
	}

	rmCmd := &cobra.Command{
		Use:   "rm <client-id>",
		Short: "Revoke a client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			filtered := cfg.Auth.Clients[:0]
			found := false
			for _, c := range cfg.Auth.Clients {
				if c.ID == args[0] {
					found = true
					continue
				}
				filtered = append(filtered, c)
			}
			if !found {
				return fmt.Errorf("client %q not found", args[0])
			}
			cfg.Auth.Clients = filtered
			if err := config.Save(GlobalOpts.ConfigPath, cfg); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "deleted", "id": args[0]})
			}
			fmt.Printf("Revoked client %q\n", args[0])
			return nil
		},
	}

	cmd.AddCommand(addCmd, lsCmd, rmCmd)
	return cmd
}
