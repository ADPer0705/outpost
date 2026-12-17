package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/tofu"
	"github.com/spf13/cobra"
)

// === Commands ================================================================

// newTOFUCmd builds `outpost tofu` (`ls`, `trust <upstream__tool>`,
// `quarantine <upstream__tool>`, `reset [upstream] [--yes]`). Each subcommand
// queries the live daemon first via [control.Client] over [resolveSocketPath],
// falling back to [openOfflineTOFUStore] only when `--socket`/`-s` was not
// explicitly passed and [isDaemonUnreachableError] is true. Registered in
// [NewRootCmd].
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
			pins := []control.TOFUPin{}
			err := runTOFUWithFallback(
				cmd,
				func(client *control.Client) error {
					live, lErr := client.ListTOFU()
					if lErr != nil {
						return lErr
					}
					if live != nil {
						pins = live
					}
					return nil
				},
				func(st *tofu.Store) error {
					if st.IsTampered() && !GlobalOpts.JSON {
						cmd.PrintErrln(
							"warning: TOFU store MAC verification failed; " +
								"run 'outpost tofu reset --yes' after review",
						)
					}
					for _, r := range st.List() {
						pins = append(pins, control.TOFUPin{
							Upstream:         r.Upstream,
							Tool:             r.Tool,
							Status:           r.Status,
							CanonicalHash:    r.CanonicalHash,
							Tier:             string(r.Tier),
							ExfilSink:        r.ExfilSink,
							LyingHint:        r.LyingHint,
							QuarantineReason: r.QuarantineReason,
						})
					}
					return nil
				},
			)
			if err != nil {
				return err
			}

			slices.SortFunc(pins, func(a, b control.TOFUPin) int {
				if c := strings.Compare(a.Upstream, b.Upstream); c != 0 {
					return c
				}
				return strings.Compare(a.Tool, b.Tool)
			})

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"pins": pins})
			}
			return printTOFULsText(cmd, pins)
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
			err := runTOFUWithFallback(
				cmd,
				func(client *control.Client) error {
					return client.ApproveTOFU(toolID)
				},
				func(st *tofu.Store) error {
					return st.Approve(toolID)
				},
			)
			if err != nil {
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
			err := runTOFUWithFallback(
				cmd,
				func(client *control.Client) error {
					return client.RevokeTOFU(toolID)
				},
				func(st *tofu.Store) error {
					return st.Revoke(toolID)
				},
			)
			if err != nil {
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
			err := runTOFUWithFallback(
				cmd,
				func(client *control.Client) error {
					return client.ResetTOFU(upstream)
				},
				func(st *tofu.Store) error {
					return st.Reset(upstream)
				},
			)
			if err != nil {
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

// runTOFUWithFallback attempts liveFn over the daemon control socket, closing
// the short-lived client cleanly, and falls back to [openOfflineTOFUStore]
// only when `--socket` was omitted and the daemon is unreachable.
func runTOFUWithFallback(
	cmd *cobra.Command,
	liveFn func(*control.Client) error,
	offlineFn func(*tofu.Store) error,
) error {
	sock, err := resolveSocketPath(cmd)
	if err != nil {
		return err
	}
	client := control.NewClient(sock)
	defer client.Close()

	err = liveFn(client)
	if err == nil {
		return nil
	}
	if cmd != nil && cmd.Flags().Changed("socket") {
		return err
	}
	if !isDaemonUnreachableError(err) {
		return err
	}
	st, sErr := openOfflineTOFUStore()
	if sErr != nil {
		return fmt.Errorf("%w (offline fallback: %w)", err, sErr)
	}
	return offlineFn(st)
}

// openOfflineTOFUStore opens the on-disk HMAC-authenticated [tofu.Store]
// directly from [GlobalOpts].ConfigPath using an HKDF-derived 32-byte subkey
// (`"outpost-tofu-hmac-v2"`) from the configured [secrets.Vault]. Used by
// [newTOFUCmd] as an offline fallback when the daemon socket is unreachable;
// rejects disabled TOFU configurations or empty store paths to prevent silent
// in-memory mutations.
func openOfflineTOFUStore() (*tofu.Store, error) {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil, err
	}
	if !config.BoolVal(cfg.Security.TOFU.Enabled, true) {
		return nil, errors.New("TOFU store is disabled")
	}

	storePath := config.ExpandPath(strings.TrimSpace(cfg.Security.TOFU.StorePath))
	auditLog := config.ExpandPath(strings.TrimSpace(cfg.Observability.AuditLog))
	if storePath == "" && auditLog != "" {
		storePath = filepath.Join(filepath.Dir(auditLog), "tofu.json")
	}
	if storePath == "" {
		return nil, errors.New(
			"TOFU store path is not configured " +
				"(set security.tofu.store_path or observability.audit_log)",
		)
	}

	vault, err := secrets.OpenVault(
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath)),
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.VaultPath)),
	)
	if err != nil {
		return nil, err
	}
	hmacKey, err := vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)
	if err != nil {
		return nil, err
	}
	return tofu.OpenStore(storePath, hmacKey, cfg.Security.TOFU.PinNewAsQuarantined)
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
