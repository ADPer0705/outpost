package cli

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/interceptor"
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
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			bound := policyClientsMap(cfg)
			list := make([]policySummaryView, 0, len(cfg.Policies))
			for _, name := range slices.Sorted(maps.Keys(cfg.Policies)) {
				clients := bound[name]
				if clients == nil {
					clients = []string{}
				}
				list = append(list, policySummaryView{
					Name:    name,
					Default: cfg.Policies[name].Default,
					Rules:   len(cfg.Policies[name].Rules),
					Clients: clients,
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
			name := strings.TrimSpace(args[0])
			if name == "" {
				return errors.New("policy name must not be empty")
			}
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			prof, ok := cfg.Policies[name]
			if !ok {
				return fmt.Errorf("policy %q not found", name)
			}
			rules := prof.Rules
			if rules == nil {
				rules = []config.PolicyRule{}
			}
			clients := policyClientsMap(cfg)[name]
			if clients == nil {
				clients = []string{}
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"name":    name,
					"default": prof.Default,
					"clients": clients,
					"rules":   rules,
				})
			}
			return printPolicyShowText(cmd.OutOrStdout(), name, prof.Default, clients, rules)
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
			if name == "" {
				return errors.New("policy name must not be empty")
			}
			defaultAction := strings.ToLower(strings.TrimSpace(defAction))

			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				if _, exists := cfg.Policies[name]; exists {
					return fmt.Errorf("policy %q already exists", name)
				}
				if cfg.Policies == nil {
					cfg.Policies = make(map[string]config.PolicyProfile)
				}
				cfg.Policies[name] = config.PolicyProfile{
					Default: defaultAction,
					Rules:   []config.PolicyRule{},
				}
				return nil
			})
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
			if name == "" {
				return errors.New("policy name must not be empty")
			}
			defaultAction := strings.ToLower(strings.TrimSpace(defAction))

			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				prof, exists := cfg.Policies[name]
				if !exists {
					return fmt.Errorf("policy %q not found", name)
				}
				prof.Default = defaultAction
				cfg.Policies[name] = prof
				return nil
			})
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
			if name == "" {
				return errors.New("policy name must not be empty")
			}
			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				if _, exists := cfg.Policies[name]; !exists {
					return fmt.Errorf("policy %q not found", name)
				}
				if clients := policyClientsMap(cfg)[name]; len(clients) > 0 {
					return fmt.Errorf(
						"cannot remove policy %q: still bound to client(s): %s",
						name, strings.Join(clients, ", "),
					)
				}
				delete(cfg.Policies, name)
				return nil
			})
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

			var insertedIdx int
			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				prof, exists := cfg.Policies[name]
				if !exists {
					return fmt.Errorf("policy %q not found", name)
				}
				if atIdx == -1 {
					insertedIdx = len(prof.Rules)
					prof.Rules = append(prof.Rules, rule)
				} else {
					if atIdx < 0 || atIdx > len(prof.Rules) {
						return fmt.Errorf(
							"--at index %d out of range [0..%d]",
							atIdx, len(prof.Rules),
						)
					}
					insertedIdx = atIdx
					prof.Rules = slices.Insert(prof.Rules, atIdx, rule)
				}
				cfg.Policies[name] = prof
				return nil
			})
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

			res, err := applyConfigChange(cmd, noReload, func(cfg *config.Config) error {
				prof, exists := cfg.Policies[name]
				if !exists {
					return fmt.Errorf("policy %q not found", name)
				}
				if idx < 0 || idx >= len(prof.Rules) {
					return fmt.Errorf(
						"rule index %d out of range for policy %q (len=%d)",
						idx, name, len(prof.Rules),
					)
				}
				prof.Rules = slices.Delete(prof.Rules, idx, idx+1)
				cfg.Policies[name] = prof
				return nil
			})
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
// [interceptor.EvaluatePolicy].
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
			clientID := strings.TrimSpace(args[0])
			upstream := strings.TrimSpace(args[1])
			tool := strings.TrimSpace(args[2])
			if clientID == "" || upstream == "" || tool == "" {
				return errors.New("client-id, upstream, and tool must not be empty")
			}

			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			if _, ok := cfg.Upstreams[upstream]; !ok {
				cmd.PrintErrf("warning: upstream %q is not defined in config\n", upstream)
			}
			res := interceptor.EvaluatePolicy(cfg, clientID, upstream, tool)
			if res.Allowed {
				if tier := findRuleMaxTier(cfg, res.Profile, res.Rule); tier != "" {
					cmd.PrintErrf(
						"warning: matched rule enforces max_tier=%s at runtime "+
							"(depends on discovered tool schema)\n",
						tier,
					)
				}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), res)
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

// policyClientsMap groups sorted client IDs by trimmed policy profile name.
func policyClientsMap(cfg *config.Config) map[string][]string {
	out := make(map[string][]string)
	for _, cl := range cfg.Auth.Clients {
		prof := strings.TrimSpace(cl.PolicyProfile)
		out[prof] = append(out[prof], cl.ID)
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out
}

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

// findRuleMaxTier extracts the configured MaxTier for a `rule[N] (...)`
// match descriptor returned by [interceptor.EvaluatePolicy], or "" if none.
func findRuleMaxTier(cfg *config.Config, profileName, ruleDesc string) string {
	if cfg == nil || profileName == "" || !strings.HasPrefix(ruleDesc, "rule[") {
		return ""
	}
	prof, ok := cfg.Policies[profileName]
	if !ok {
		return ""
	}
	endIdx := strings.IndexByte(ruleDesc, ']')
	if endIdx <= len("rule[") {
		return ""
	}
	idx, err := strconv.Atoi(ruleDesc[len("rule["):endIdx])
	if err != nil || idx < 0 || idx >= len(prof.Rules) {
		return ""
	}
	return strings.TrimSpace(prof.Rules[idx].MaxTier)
}
