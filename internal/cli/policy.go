package cli

import (
	"errors"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/spf13/cobra"
)

// newPolicyCmd builds `outpost policy` (`check <client-id> <upstream> <tool>`),
// trimming and requiring non-empty positional arguments, loading `outpost.yaml`
// offline via [config.Load], and evaluating static access rules via
// [interceptor.EvaluatePolicy] (`ALLOW`, `ASK`, or `DENY`, or JSON
// `PolicyCheckResponse`). Because evaluation is offline without live MCP
// discovery, runtime compiled `BlastRadius` (`max_tier`) limits are not
// enforced. Registered in [NewRootCmd].
func newPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Inspect and simulate access control policies",
	}

	checkCmd := &cobra.Command{
		Use:   "check <client-id> <upstream> <tool>",
		Short: "Dry-run a tool call against configured policy rules",
		Args:  cobra.ExactArgs(3),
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
			if ruleMaxTier := findRuleMaxTier(cfg, res.Profile, res.Rule); ruleMaxTier != "" {
				cmd.PrintErrf("warning: matched rule enforces max_tier=%s at runtime (depends on discovered tool schema)\n", ruleMaxTier)
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), res)
			}
			verdict := "DENY"
			if res.Action == "ask" {
				verdict = "ASK"
			} else if res.Allowed {
				verdict = "ALLOW"
			}
			cmd.Printf("%s  (profile=%s, rule=%s, reason=%s)\n", verdict, res.Profile, res.Rule, res.Reason)
			return nil
		},
	}

	cmd.AddCommand(checkCmd)
	return cmd
}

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
	var idx int
	for _, ch := range ruleDesc[len("rule["):endIdx] {
		if ch < '0' || ch > '9' {
			return ""
		}
		idx = idx*10 + int(ch-'0')
	}
	if idx < 0 || idx >= len(prof.Rules) {
		return ""
	}
	return strings.TrimSpace(prof.Rules[idx].MaxTier)
}
