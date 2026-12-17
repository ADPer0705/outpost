package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// === Commands ================================================================

// newClientCmd builds `outpost client` (`add`, `ls`, `rm`, `rotate`, `set`)
// for managing authorized MCP client credentials and policy bindings in
// `outpost.yaml`. Registered in [NewRootCmd].
func newClientCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "client",
		GroupID: "access",
		Short:   "Manage MCP client credentials and policy bindings",
	}

	cmd.AddCommand(
		newClientAddCmd(),
		newClientLsCmd(),
		newClientRmCmd(),
		newClientRotateCmd(),
		newClientSetCmd(),
	)
	return cmd
}

// newClientAddCmd builds `outpost client add <client-id>`, registering a new
// client bound to `--policy`, minting a one-time Bearer token, and reloading a
// running daemon unless `--no-reload` is passed.
func newClientAddCmd() *cobra.Command {
	var (
		policy   string
		noReload bool
	)
	cmd := &cobra.Command{
		Use:   "add <client-id>",
		Short: "Register a client and mint a Bearer token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			clientID := strings.TrimSpace(args[0])
			if clientID == "" {
				return errors.New("client id must not be empty")
			}
			pol := strings.TrimSpace(policy)
			if pol == "" {
				return errors.New("policy must not be empty")
			}

			var token string
			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				if err := ensurePolicyExists(cfg, pol); err != nil {
					return err
				}
				if findClientIndex(cfg.Auth.Clients, clientID) >= 0 {
					return fmt.Errorf("client %q already exists", clientID)
				}
				var hashStr string
				var mintErr error
				token, hashStr, mintErr = mintBearerToken()
				if mintErr != nil {
					return mintErr
				}
				cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
					ID:            clientID,
					TokenHash:     hashStr,
					PolicyProfile: pol,
				})
				return nil
			})
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"id":       clientID,
					"policy":   pol,
					"token":    token,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Client %q registered (policy: %s)\nBearer Token (save now, shown once): %s\n",
				clientID, pol, token,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().StringVar(&policy, "policy", "dev-standard", "policy to bind")
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	_ = cmd.RegisterFlagCompletionFunc(
		"policy",
		func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
			return sortedPolicyNames(), cobra.ShellCompDirectiveNoFileComp
		},
	)
	return cmd
}

// newClientLsCmd builds `outpost client ls`, printing registered client IDs and
// their bound policy profiles sorted deterministically by client ID.
func newClientLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List registered clients",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			clients := slices.Clone(cfg.Auth.Clients)
			if clients == nil {
				clients = []config.ClientConfig{}
			}
			slices.SortFunc(clients, func(a, b config.ClientConfig) int {
				return strings.Compare(a.ID, b.ID)
			})
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"clients": clients})
			}
			return printClientsText(cmd.OutOrStdout(), clients)
		},
	}
}

// newClientRmCmd builds `outpost client rm <client-id>`, revoking a registered
// client from `auth.clients`.
func newClientRmCmd() *cobra.Command {
	var noReload bool
	cmd := &cobra.Command{
		Use:               "rm <client-id>",
		Short:             "Revoke a client",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeClientIDs,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientID := strings.TrimSpace(args[0])
			if clientID == "" {
				return errors.New("client id must not be empty")
			}

			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				idx := findClientIndex(cfg.Auth.Clients, clientID)
				if idx < 0 {
					return fmt.Errorf("client %q not found", clientID)
				}
				cfg.Auth.Clients = slices.Delete(cfg.Auth.Clients, idx, idx+1)
				return nil
			})
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "deleted",
					"id":       clientID,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Revoked client %q\n",
				clientID,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// newClientRotateCmd builds `outpost client rotate <client-id>`, replacing a
// client's SHA-256 token digest with a freshly minted Bearer token while
// preserving its policy binding.
func newClientRotateCmd() *cobra.Command {
	var noReload bool
	cmd := &cobra.Command{
		Use:               "rotate <client-id>",
		Short:             "Mint a new Bearer token for an existing client",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeClientIDs,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientID := strings.TrimSpace(args[0])
			if clientID == "" {
				return errors.New("client id must not be empty")
			}

			var token, pol string
			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				idx := findClientIndex(cfg.Auth.Clients, clientID)
				if idx < 0 {
					return fmt.Errorf("client %q not found", clientID)
				}
				var hashStr string
				var mintErr error
				token, hashStr, mintErr = mintBearerToken()
				if mintErr != nil {
					return mintErr
				}
				cfg.Auth.Clients[idx].TokenHash = hashStr
				pol = cfg.Auth.Clients[idx].PolicyProfile
				return nil
			})
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"id":       clientID,
					"policy":   pol,
					"token":    token,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Rotated token for client %q (policy: %s)\n"+
					"Bearer Token (save now, shown once): %s\n",
				clientID, pol, token,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// newClientSetCmd builds `outpost client set <client-id> --policy <name>`,
// rebinding an existing client to another configured policy profile.
func newClientSetCmd() *cobra.Command {
	var (
		policy   string
		noReload bool
	)
	cmd := &cobra.Command{
		Use:               "set <client-id>",
		Short:             "Update an existing client's bound policy",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeClientIDs,
		RunE: func(cmd *cobra.Command, args []string) error {
			clientID := strings.TrimSpace(args[0])
			if clientID == "" {
				return errors.New("client id must not be empty")
			}
			pol := strings.TrimSpace(policy)
			if pol == "" {
				return errors.New("--policy must not be empty")
			}

			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				idx := findClientIndex(cfg.Auth.Clients, clientID)
				if idx < 0 {
					return fmt.Errorf("client %q not found", clientID)
				}
				if err := ensurePolicyExists(cfg, pol); err != nil {
					return err
				}
				cfg.Auth.Clients[idx].PolicyProfile = pol
				return nil
			})
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "updated",
					"id":       clientID,
					"policy":   pol,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Updated client %q policy to %q\n",
				clientID, pol,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().StringVar(&policy, "policy", "", "policy to bind (required)")
	_ = cmd.MarkFlagRequired("policy")
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	_ = cmd.RegisterFlagCompletionFunc(
		"policy",
		func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
			return sortedPolicyNames(), cobra.ShellCompDirectiveNoFileComp
		},
	)
	return cmd
}

// === Helpers =================================================================

// mintBearerToken generates a 24-byte (192-bit) CSPRNG `op_live_<hex>` Bearer
// token alongside its lowercase `sha256:<hex>` digest for `outpost.yaml`.
func mintBearerToken() (token, tokenHash string, err error) {
	raw := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", "", err
	}
	token = "op_live_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	tokenHash = "sha256:" + hex.EncodeToString(sum[:])
	return token, tokenHash, nil
}

// ensurePolicyExists verifies that policy is present in cfg.Policies, listing
// sorted available policy names when missing.
func ensurePolicyExists(cfg *config.Config, policy string) error {
	if _, ok := cfg.Policies[policy]; ok {
		return nil
	}
	available := slices.Sorted(maps.Keys(cfg.Policies))
	if len(available) == 0 {
		return fmt.Errorf("unknown policy %q (no policies defined in config)", policy)
	}
	return fmt.Errorf(
		"unknown policy %q (available: %s)",
		policy,
		strings.Join(available, ", "),
	)
}

// findClientIndex returns the index of clientID inside clients, or -1 if
// absent.
func findClientIndex(clients []config.ClientConfig, clientID string) int {
	for i, c := range clients {
		if c.ID == clientID {
			return i
		}
	}
	return -1
}

// printClientsText writes aligned client rows for `outpost client ls`.
func printClientsText(w io.Writer, clients []config.ClientConfig) error {
	if len(clients) == 0 {
		_, err := fmt.Fprintln(w, "No clients registered.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range clients {
		if _, err := fmt.Fprintf(tw, "%s\tpolicy=%s\n", c.ID, c.PolicyProfile); err != nil {
			return err
		}
	}
	return tw.Flush()
}
