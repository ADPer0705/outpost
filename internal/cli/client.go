package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// newClientCmd builds `outpost client` (`add [--profile]`, `ls`, `rm`),
// managing `cfg.Auth.Clients` in `outpost.yaml` via [config.Load] and
// [config.Save]. `add` validates and trims client ID and policy profile against
// `cfg.Policies`, mints an `op_live_<48-hex>` bearer token via `crypto/rand`,
// and persists only its `sha256:<hex>` digest. `ls` rejects positional
// arguments via [cobra.NoArgs] and omits `TokenHash` in `--json` output, and
// `rm` trims `<client-id>` symmetrically with `add`. Registered in [NewRootCmd].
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
			clientID := strings.TrimSpace(args[0])
			if clientID == "" {
				return errors.New("client id must not be empty")
			}
			profile = strings.TrimSpace(profile)
			if profile == "" {
				return errors.New("policy profile must not be empty")
			}

			var token string
			if err := config.WithLock(GlobalOpts.ConfigPath, func() error {
				cfg, err := config.Load(GlobalOpts.ConfigPath)
				if err != nil {
					return err
				}
				if _, ok := cfg.Policies[profile]; !ok {
					available := make([]string, 0, len(cfg.Policies))
					for k := range cfg.Policies {
						available = append(available, k)
					}
					slices.Sort(available)
					if len(available) == 0 {
						return fmt.Errorf("unknown policy profile %q (no policies defined in config)", profile)
					}
					return fmt.Errorf("unknown policy profile %q (available: %s)", profile, strings.Join(available, ", "))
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
				token = "op_live_" + hex.EncodeToString(raw)
				sum := sha256.Sum256([]byte(token))
				hashStr := "sha256:" + hex.EncodeToString(sum[:])

				cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
					ID:            clientID,
					TokenHash:     hashStr,
					PolicyProfile: profile,
				})
				return config.Save(GlobalOpts.ConfigPath, cfg)
			}); err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"id":      clientID,
					"profile": profile,
					"token":   token,
				})
			}
			cmd.Printf("Client %q registered (profile: %s)\n", clientID, profile)
			cmd.Printf("Bearer Token (save now, shown once): %s\n", token)
			cmd.Println("Note: run 'outpost reload' if the daemon is running to activate the new client.")
			return nil
		},
	}
	addCmd.Flags().StringVar(&profile, "profile", "dev-standard", "policy profile to bind")

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List registered clients",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			clients := cfg.Auth.Clients
			if clients == nil {
				clients = []config.ClientConfig{}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"clients": clients})
			}
			if len(clients) == 0 {
				cmd.Println("No clients registered.")
				return nil
			}
			for _, c := range clients {
				cmd.Printf("%-20s profile=%s\n", c.ID, c.PolicyProfile)
			}
			return nil
		},
	}

	rmCmd := &cobra.Command{
		Use:   "rm <client-id>",
		Short: "Revoke a client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientID := strings.TrimSpace(args[0])
			if clientID == "" {
				return errors.New("client id must not be empty")
			}

			if err := config.WithLock(GlobalOpts.ConfigPath, func() error {
				cfg, err := config.Load(GlobalOpts.ConfigPath)
				if err != nil {
					return err
				}
				filtered := make([]config.ClientConfig, 0, len(cfg.Auth.Clients))
				found := false
				for _, c := range cfg.Auth.Clients {
					if c.ID == clientID {
						found = true
						continue
					}
					filtered = append(filtered, c)
				}
				if !found {
					return fmt.Errorf("client %q not found", clientID)
				}
				cfg.Auth.Clients = filtered
				return config.Save(GlobalOpts.ConfigPath, cfg)
			}); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "deleted", "id": clientID})
			}
			cmd.Printf("Revoked client %q\n", clientID)
			cmd.Println("Note: run 'outpost reload' if the daemon is running so the revoked token is rejected immediately.")
			return nil
		},
	}

	cmd.AddCommand(addCmd, lsCmd, rmCmd)
	return cmd
}
