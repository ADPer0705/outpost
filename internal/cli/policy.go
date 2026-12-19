package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// === Types ===================================================================

// policySummaryView represents a single policy row in `outpost policy ls`
// JSON output.
type policySummaryView struct {
	Name    string   `json:"name"`
	Default string   `json:"default"`
	Rules   int      `json:"rules"`
	Clients []string `json:"clients"`
}

// === Commands ================================================================

// newPolicyCmd builds `outpost policy` (`ls`, `show`, `add`, `set`, `rm`,
// `rule`, `check`) for inspecting, editing, and dry-running authorization
// policies. Registered in [NewRootCmd].
func newPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "policy",
		GroupID: "access",
		Short:   "Manage and dry-run access control policies",
	}

	cmd.AddCommand(
		newPolicyLsCmd(),
		newPolicyShowCmd(),
		newPolicyAddCmd(),
		newPolicySetCmd(),
		newPolicyRmCmd(),
		newPolicyRuleCmd(),
		newPolicyCheckCmd(),
	)
	return cmd
}

// newPolicyLsCmd builds `outpost policy ls`, listing configured policies
// sorted by name along with default actions, rule counts, and bound clients.
func newPolicyLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List configured policies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			details, err := newAdminService(cmd).ListPolicies()
			if err != nil {
				return err
			}
			list := make([]policySummaryView, 0, len(details))
			for _, d := range details {
				list = append(list, policySummaryView{
					Name:    d.Name,
					Default: d.Default,
					Rules:   len(d.Rules),
					Clients: d.Clients,
				})
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"policies": list})
			}
			return printPolicyLsText(cmd.OutOrStdout(), list)
		},
	}
}

// newPolicyShowCmd builds `outpost policy show <policy>`, displaying a
// profile's default action, bound clients, and numbered evaluation rules.
func newPolicyShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "show <policy>",
		Short:             "Show policy default action, bound clients, and numbered rules",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completePolicyNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			detail, err := newAdminService(cmd).GetPolicy(args[0])
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), detail)
			}
			return printPolicyShowText(
				cmd.OutOrStdout(),
				detail.Name,
				detail.Default,
				detail.Clients,
				detail.Rules,
			)
		},
	}
}

// newPolicyAddCmd builds `outpost policy add <policy>`, creating a new policy
// profile and triggering a live daemon reload unless `--no-reload` is set.
func newPolicyAddCmd() *cobra.Command {
	var (
		defAction string
		noReload  bool
	)
	cmd := &cobra.Command{
		Use:   "add <policy>",
		Short: "Create a new authorization policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			defaultAction := strings.ToLower(strings.TrimSpace(defAction))

			res, err := newAdminService(cmd).UpsertPolicy(name, defaultAction, true, noReload)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "added",
					"name":     name,
					"default":  defaultAction,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Added policy %q (default: %s)\n",
				name, defaultAction,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().StringVar(
		&defAction,
		"default",
		"deny",
		"default action (deny | ask | allow)",
	)
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// newPolicySetCmd builds `outpost policy set <policy>`, updating the policy's
// default fallback verdict.
func newPolicySetCmd() *cobra.Command {
	var (
		defAction string
		noReload  bool
	)
	cmd := &cobra.Command{
		Use:               "set <policy>",
		Short:             "Update an existing policy's default action",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completePolicyNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			defaultAction := strings.ToLower(strings.TrimSpace(defAction))

			res, err := newAdminService(cmd).UpsertPolicy(name, defaultAction, false, noReload)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "updated",
					"name":     name,
					"default":  defaultAction,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Updated policy %q default to %s\n",
				name, defaultAction,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().StringVar(&defAction, "default", "", "default action (deny | ask | allow)")
	_ = cmd.MarkFlagRequired("default")
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// newPolicyRmCmd builds `outpost policy rm <policy>`, deleting an unbound
// policy profile while refusing deletion when clients reference it.
func newPolicyRmCmd() *cobra.Command {
	var noReload bool
	cmd := &cobra.Command{
		Use:               "rm <policy>",
		Short:             "Remove an authorization policy (refuses while clients are bound)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completePolicyNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			res, err := newAdminService(cmd).DeletePolicy(name, noReload)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "deleted",
					"name":     name,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed policy %q\n", name); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	return cmd
}

// newPolicyRuleCmd builds `outpost policy rule` (`add`, `rm`) for inserting or
// deleting ordered rules inside a policy profile.
func newPolicyRuleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rule",
		Short: "Add or remove numbered rules within a policy",
	}
	cmd.AddCommand(newPolicyRuleAddCmd(), newPolicyRuleRmCmd())
	return cmd
}

// newPolicyRuleAddCmd builds `outpost policy rule add <policy>`, appending or
// inserting a validated [config.PolicyRule] at `--at`.
func newPolicyRuleAddCmd() *cobra.Command {
	var (
		upstream string
		tools    []string
		action   string
		maxTier  string
		atIdx    int
		noReload bool
	)
	cmd := &cobra.Command{
		Use:               "add <policy>",
		Short:             "Add a rule to a policy (appends by default, or inserts at --at N)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completePolicyNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("policy name must not be empty")
			}
			trimmedTools := make([]string, 0, len(tools))
			for i, rawPat := range tools {
				pat := strings.TrimSpace(rawPat)
				if pat == "" {
					return fmt.Errorf("--tool pattern at index %d must not be empty", i)
				}
				trimmedTools = append(trimmedTools, pat)
			}
			rule := config.PolicyRule{
				Upstream: strings.TrimSpace(upstream),
				Tools:    trimmedTools,
				Action:   strings.ToLower(strings.TrimSpace(action)),
				MaxTier:  strings.ToUpper(strings.TrimSpace(maxTier)),
			}

			insertedIdx, res, err := newAdminService(cmd).AddRule(name, rule, atIdx, noReload)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "added",
					"policy":   name,
					"index":    insertedIdx,
					"rule":     rule,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Added rule[%d] to policy %q\n",
				insertedIdx, name,
			); err != nil {
				return err
			}
			printReloadNote(cmd, noReload, res.Reloaded)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&upstream, "upstream", "", "upstream name or glob pattern (required)")
	f.StringArrayVar(&tools, "tool", nil, "tool name or glob pattern (repeatable; required)")
	f.StringVar(&action, "action", "", "rule verdict (allow | deny | ask; required)")
	f.StringVar(
		&maxTier,
		"max-tier",
		"",
		"optional max tier cap (TIER_0_READ..TIER_3_DESTRUCTIVE)",
	)
	f.IntVar(&atIdx, "at", -1, "0-based insertion index (-1 appends to end)")
	f.BoolVar(&noReload, "no-reload", false, "do not auto-reload running daemon")
	_ = cmd.MarkFlagRequired("upstream")
	_ = cmd.MarkFlagRequired("tool")
	_ = cmd.MarkFlagRequired("action")
	return cmd
}

// newPolicyRuleRmCmd builds `outpost policy rule rm <policy> <index>`,
// deleting the indexed rule from a policy profile.
func newPolicyRuleRmCmd() *cobra.Command {
	var noReload bool
	cmd := &cobra.Command{
		Use:               "rm <policy> <index>",
		Short:             "Remove rule[index] from a policy",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: completePolicyNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("policy name must not be empty")
			}
			idx, convErr := strconv.Atoi(strings.TrimSpace(args[1]))
			if convErr != nil {
				return fmt.Errorf("invalid rule index %q: must be an integer", args[1])
			}

			res, err := newAdminService(cmd).DeleteRule(name, idx, noReload)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"status":   "deleted",
					"policy":   name,
					"index":    idx,
					"reloaded": res.Reloaded,
				})
			}
			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"Removed rule[%d] from policy %q\n",
				idx, name,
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

// newPolicyCheckCmd builds `outpost policy check <client-id> <upstream>
// <tool>`, dry-running offline rule evaluation via
// [admin.Service.CheckPolicy].
func newPolicyCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check <client-id> <upstream> <tool>",
		Short: "Dry-run a tool call against configured policy rules",
		Args:  cobra.ExactArgs(3),
		ValidArgsFunction: func(_ *cobra.Command, args []string, _ string) (
			[]string, cobra.ShellCompDirective,
		) {
			switch len(args) {
			case 0:
				return sortedClientIDs(), cobra.ShellCompDirectiveNoFileComp
			case 1:
				return sortedUpstreamNames(), cobra.ShellCompDirectiveNoFileComp
			default:
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			upstream := strings.TrimSpace(args[1])
			res, err := newAdminService(cmd).CheckPolicy(args[0], upstream, args[2])
			if err != nil {
				return err
			}
			if res.UnknownUpstream {
				cmd.PrintErrf("warning: upstream %q is not defined in config\n", upstream)
			}
			if res.MatchedRuleMaxTier != "" {
				cmd.PrintErrf(
					"warning: matched rule enforces max_tier=%s at runtime "+
						"(depends on discovered tool schema)\n",
					res.MatchedRuleMaxTier,
				)
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), res.PolicyCheckResponse)
			}

			verdict := "DENY"
			if res.Allowed {
				switch res.Action {
				case "ask":
					verdict = "ASK"
				case "allow":
					verdict = "ALLOW"
				}
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"%s  (profile=%s, rule=%s, reason=%s)\n",
				verdict, res.Profile, res.Rule, res.Reason,
			)
			return err
		},
	}
}

// === Helpers =================================================================

// printPolicyLsText writes aligned summary rows for `outpost policy ls`.
func printPolicyLsText(w io.Writer, list []policySummaryView) error {
	if len(list) == 0 {
		_, err := fmt.Fprintln(w, "No policies defined.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, p := range list {
		clientsStr := "-"
		if len(p.Clients) > 0 {
			clientsStr = strings.Join(p.Clients, ",")
		}
		if _, err := fmt.Fprintf(
			tw,
			"%s\tdefault=%s\trules=%d\tclients=%s\n",
			p.Name, p.Default, p.Rules, clientsStr,
		); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// printPolicyShowText renders full policy details and numbered rules for
// `outpost policy show`.
func printPolicyShowText(
	w io.Writer,
	name, defaultAction string,
	clients []string,
	rules []config.PolicyRule,
) error {
	clientsLine := "(none)"
	if len(clients) > 0 {
		clientsLine = strings.Join(clients, ", ")
	}
	if _, err := fmt.Fprintf(
		w,
		"Policy:  %s\nDefault: %s\nClients: %s\n",
		name, defaultAction, clientsLine,
	); err != nil {
		return err
	}
	if len(rules) == 0 {
		_, err := fmt.Fprintln(w, "Rules:   (none)")
		return err
	}
	if _, err := fmt.Fprintln(w, "Rules:"); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for i, r := range rules {
		tier := ""
		if maxTier := strings.TrimSpace(r.MaxTier); maxTier != "" {
			tier = "\tmax_tier=" + maxTier
		}
		if _, err := fmt.Fprintf(
			tw,
			"  rule[%d]\tupstream=%s\ttools=%s\taction=%s%s\n",
			i, r.Upstream, strings.Join(r.Tools, ","), r.Action, tier,
		); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func findRuleMaxTier(cfg *config.Config, profileName, ruleDesc string) string {
	return admin.FindRuleMaxTier(cfg, profileName, ruleDesc)
}

func policyClientsMap(cfg *config.Config) map[string][]string {
	return admin.PolicyClientsMap(cfg)
}
