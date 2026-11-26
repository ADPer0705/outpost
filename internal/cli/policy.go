package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/interceptor"
	"github.com/spf13/cobra"
)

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
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			res := interceptor.EvaluatePolicy(cfg, args[0], args[1], args[2])
			if GlobalOpts.JSON {
				return PrintJSON(res)
			}
			verdict := "DENY"
			if res.Action == "ask" {
				verdict = "ASK"
			} else if res.Allowed {
				verdict = "ALLOW"
			}
			fmt.Printf("%s  (profile=%s, rule=%s, reason=%s)\n", verdict, res.Profile, res.Rule, res.Reason)
			return nil
		},
	}

	cmd.AddCommand(checkCmd)
	return cmd
}
