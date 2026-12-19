package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/ADPer0705/outpost/internal/admin"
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
			res, err := newAdminService(cmd).AddClient(args[0], policy, noReload)
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), res)
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Client %q registered (policy: %s)\nBearer Token (save now, shown once): %s\n",
				res.ID, res.Policy, res.Token,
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
			clients, err := newAdminService(cmd).ListClients()
			if err != nil {
				return err
			}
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
			res, err := newAdminService(cmd).DeleteClient(clientID, noReload)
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
			res, err := newAdminService(cmd).RotateClientToken(args[0], noReload)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), res)
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Rotated token for client %q (policy: %s)\n"+
					"Bearer Token (save now, shown once): %s\n",
				res.ID, res.Policy, res.Token,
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

			res, err := newAdminService(cmd).SetClientPolicy(clientID, pol, noReload)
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

func mintBearerToken() (string, string, error) {
	return admin.MintBearerToken()
}

func ensurePolicyExists(cfg *config.Config, policy string) error {
	return admin.EnsurePolicyExists(cfg, policy)
}

func findClientIndex(clients []config.ClientConfig, clientID string) int {
	return admin.FindClientIndex(clients, clientID)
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
