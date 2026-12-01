package cli

import (
	"errors"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/spf13/cobra"
)

// newPreflightCmd builds `outpost preflight [--strict] [--mcp-json]`,
// rejecting positional arguments ([cobra.NoArgs]), loading `outpost.yaml`
// offline via [config.Load], running [preflight.CheckConfig] and optional
// [preflight.CheckMCPJSON], emitting findings or JSON `{critical, count,
// findings}`, and failing under `--strict` when [preflight.HasCritical] is
// true (via a silent [ExitError] when `--json` is set). Registered in
// [NewRootCmd].
func newPreflightCmd() *cobra.Command {
	var (
		strict  bool
		mcpJSON string
	)

	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Static security audit of outpost.yaml and optional mcp.json before launch",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				return err
			}
			findings := preflight.CheckConfig(cfg)
			if mcpJSON != "" {
				mcpFindings, err := preflight.CheckMCPJSON(mcpJSON)
				if err != nil {
					return err
				}
				findings = append(findings, mcpFindings...)
			}
			if findings == nil {
				findings = []preflight.Finding{}
			}

			if GlobalOpts.JSON {
				if err := printJSONTo(cmd.OutOrStdout(), map[string]any{
					"critical": preflight.HasCritical(findings),
					"count":    len(findings),
					"findings": findings,
				}); err != nil {
					return err
				}
			} else if len(findings) == 0 {
				cmd.Println("No security issues found.")
			} else {
				for _, f := range findings {
					cmd.Printf("[%-8s] %-26s %-32s %s\n", f.Severity, f.Code, f.Target, f.Message)
				}
			}

			if strict && preflight.HasCritical(findings) {
				err := errors.New("strict preflight failed: critical security findings detected")
				if GlobalOpts.JSON {
					return &ExitError{Code: 1, Err: err, Silent: true}
				}
				return err
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&strict, "strict", false, "exit non-zero if any CRITICAL findings are present")
	cmd.Flags().StringVar(&mcpJSON, "mcp-json", "", "optional external mcp.json file to scan")
	return cmd
}
