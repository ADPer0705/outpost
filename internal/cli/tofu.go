package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/tofu"
	"github.com/spf13/cobra"
)

// === Commands ================================================================

// newTOFUCmd builds `outpost tofu` (`ls`, `trust <upstream__tool>`,
// `quarantine <upstream__tool>`, `reset [upstream] [--yes]`). Each subcommand
// delegates to [admin.Service], which queries the live daemon first and falls
// back to the on-disk store only when `--socket`/`-s` was omitted and the
// daemon is unreachable. Registered in [NewRootCmd].
func newTOFUCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "tofu",
		GroupID: "runtime",
		Short:   "Inspect and manage TOFU tool pins and rug-pull quarantines",
	}
	cmd.AddCommand(
		newTOFULsCmd(),
		newTOFUTrustCmd(),
		newTOFUQuarantineCmd(),
		newTOFUResetCmd(),
	)
	return cmd
}

// newTOFULsCmd builds `outpost tofu ls`, sorting all recorded pins by
// `(Upstream, Tool)` and rendering aligned text or `{"pins": [...]}` JSON.
func newTOFULsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List pinned tools and quarantine status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newAdminServiceWithSocket(cmd, false)
			if err != nil {
				return err
			}
			res, err := svc.ListTOFU()
			if err != nil {
				return err
			}
			if !res.Live && res.Tampered && !GlobalOpts.JSON {
				cmd.PrintErrln(
					"warning: TOFU store MAC verification failed; " +
						"run 'outpost tofu reset --yes' after review",
				)
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"pins": res.Pins})
			}
			return printTOFULsText(cmd, res.Pins)
		},
	}
}

// newTOFUTrustCmd builds `outpost tofu trust <upstream__tool>`, approving a
// quarantined pin on the live daemon or offline store.
func newTOFUTrustCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "trust <upstream__tool>",
		Short: "Approve a quarantined tool definition",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			toolID := strings.TrimSpace(args[0])
			if toolID == "" {
				return errors.New("tool identifier must not be empty")
			}
			svc, err := newAdminServiceWithSocket(cmd, false)
			if err != nil {
				return err
			}
			if err := svc.ApproveTOFU(toolID); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "trusted",
					"tool":   toolID,
				})
			}
			cmd.Printf("Trusted %s\n", toolID)
			return nil
		},
	}
}

// newTOFUQuarantineCmd builds `outpost tofu quarantine <upstream__tool>`,
// revoking trust for an existing pin on the live daemon or offline store.
func newTOFUQuarantineCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "quarantine <upstream__tool>",
		Short: "Quarantine a pinned tool",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			toolID := strings.TrimSpace(args[0])
			if toolID == "" {
				return errors.New("tool identifier must not be empty")
			}
			svc, err := newAdminServiceWithSocket(cmd, false)
			if err != nil {
				return err
			}
			if err := svc.RevokeTOFU(toolID); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "quarantined",
					"tool":   toolID,
				})
			}
			cmd.Printf("Quarantined %s\n", toolID)
			return nil
		},
	}
}

// newTOFUResetCmd builds `outpost tofu reset [upstream] [--yes]`, clearing
// pins for one upstream or across all upstreams when `--yes` is confirmed.
func newTOFUResetCmd() *cobra.Command {
	var resetAllYes bool
	cmd := &cobra.Command{
		Use:               "reset [upstream]",
		Short:             "Reset TOFU pins for an upstream (or all upstreams with --yes)",
		Args:              cobra.RangeArgs(0, 1),
		ValidArgsFunction: completeUpstreamNames,
		RunE: func(cmd *cobra.Command, args []string) error {
			upstream := ""
			if len(args) == 1 {
				upstream = strings.TrimSpace(args[0])
				if upstream == "" {
					return errors.New("upstream name must not be empty when specified")
				}
			} else if !resetAllYes {
				return errors.New(
					"resetting all TOFU pins requires --yes (or specify an upstream name)",
				)
			}
			svc, err := newAdminServiceWithSocket(cmd, false)
			if err != nil {
				return err
			}
			if err := svc.ResetTOFU(upstream); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status":   "reset",
					"upstream": upstream,
				})
			}
			if upstream == "" {
				cmd.Println("Reset all TOFU pins.")
			} else {
				cmd.Printf("Reset TOFU pins for %s.\n", upstream)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(
		&resetAllYes,
		"yes",
		false,
		"confirm resetting TOFU pins across all upstreams",
	)
	return cmd
}

// === Helpers =================================================================

func runTOFUWithFallback(
	cmd *cobra.Command,
	liveFn func(*control.Client) error,
	offlineFn func(*tofu.Store) error,
) error {
	svc, err := newAdminServiceWithSocket(cmd, false)
	if err != nil {
		return err
	}
	return svc.RunTOFUWithFallback(liveFn, offlineFn)
}

// openOfflineTOFUStore opens the on-disk HMAC-authenticated [tofu.Store]
// directly from [GlobalOpts].ConfigPath.
func openOfflineTOFUStore() (*tofu.Store, error) {
	return newAdminService(nil).OpenOfflineTOFUStore()
}

// printTOFULsText formats recorded TOFU pins to cmd's stdout writer.
func printTOFULsText(cmd *cobra.Command, pins []control.TOFUPin) error {
	out := cmd.OutOrStdout()
	if len(pins) == 0 {
		_, err := fmt.Fprintln(out, "No TOFU tool pins recorded.")
		return err
	}
	for _, p := range pins {
		hashShort := p.CanonicalHash
		if len(hashShort) > 12 {
			hashShort = hashShort[:12]
		}
		if _, err := fmt.Fprintf(
			out,
			"%-32s status=%-11s tier=%-19s sink=%-5v hash=%s",
			p.Upstream+"__"+p.Tool,
			p.Status,
			p.Tier,
			p.ExfilSink,
			hashShort,
		); err != nil {
			return err
		}
		if p.QuarantineReason != "" {
			if _, err := fmt.Fprintf(out, "  (%s)", p.QuarantineReason); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(out); err != nil {
			return err
		}
	}
	return nil
}
