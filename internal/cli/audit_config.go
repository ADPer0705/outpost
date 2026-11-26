package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/staticaudit"
	"github.com/spf13/cobra"
)

func newAuditConfigCmd() *cobra.Command {
	var (
		strict  bool
		mcpJSON string
	)

	cmd := &cobra.Command{
		Use:   "audit-config",
		Short: "Static security audit of outpost.yaml and optional mcp.json before launch",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			findings := staticaudit.AuditConfig(cfg)
			if mcpJSON != "" {
				mcpFindings, err := staticaudit.AuditMCPJSON(mcpJSON)
				if err != nil {
					return err
				}
				findings = append(findings, mcpFindings...)
			}

			if GlobalOpts.JSON {
				if err := PrintJSON(map[string]any{
					"critical": staticaudit.HasCritical(findings),
					"count":    len(findings),
					"findings": findings,
				}); err != nil {
					return err
				}
			} else if len(findings) == 0 {
				fmt.Println("No security issues found.")
			} else {
				for _, f := range findings {
					fmt.Printf("[%-8s] %-26s %-32s %s\n", f.Severity, f.Code, f.Target, f.Message)
				}
			}

			if strict && staticaudit.HasCritical(findings) {
				return fmt.Errorf("strict audit failed: critical security findings detected")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&strict, "strict", false, "exit non-zero if any CRITICAL findings are present")
	cmd.Flags().StringVar(&mcpJSON, "mcp-json", "", "optional external mcp.json file to scan")
	return cmd
}
