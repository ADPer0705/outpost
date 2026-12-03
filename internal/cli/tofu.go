package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/tofu"
	"github.com/spf13/cobra"
)

// isDaemonUnreachableError reports whether err from [control.Client] reflects
// a transport/socket dial failure rather than an HTTP error returned by a live
// daemon. Used by [newTOFUCmd] so offline `tofu.json` fallback only runs when
// the control socket is unreachable.
func isDaemonUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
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
	storePath := config.ExpandPath(cfg.Security.TOFU.StorePath)
	if storePath == "" && cfg.Observability.AuditLog != "" {
		storePath = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Observability.AuditLog)), "tofu.json")
	}
	if strings.TrimSpace(storePath) == "" {
		return nil, errors.New("TOFU store path is not configured (set security.tofu.store_path or observability.audit_log)")
	}
	vault, err := secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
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

// newTOFUCmd builds `outpost tofu` (`ls`, `trust <upstream__tool>`,
// `revoke <upstream__tool>`, `reset [upstream] [--yes]`). Each subcommand
// queries the live daemon first via [control.Client] over [resolveSocketPath],
// falling back to [openOfflineTOFUStore] only when `--socket`/`-s` was not
// explicitly passed and [isDaemonUnreachableError] is true (wrapping both
// errors with `%w`). `ls` rejects positional arguments via [cobra.NoArgs] and
// sorts pins by `(Upstream, Tool)`; `reset` rejects an empty explicit
// `[upstream]` argument and requires `--yes` when `[upstream]` is omitted so
// pins across all upstreams are not wiped accidentally. Registered in
// [NewRootCmd].
func newTOFUCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tofu",
		Short: "Inspect and manage TOFU tool pins and rug-pull quarantines",
	}

	runWithOfflineFallback := func(
		c *cobra.Command,
		liveFn func(*control.Client) error,
		offlineFn func(*tofu.Store) error,
	) error {
		sock, err := resolveSocketPath(c)
		if err != nil {
			return err
		}
		client := control.NewClient(sock)
		err = liveFn(client)
		if err == nil {
			return nil
		}
		if c != nil && c.Flags().Changed("socket") {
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

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List pinned tools and quarantine status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pins := []control.TOFUPin{}
			err := runWithOfflineFallback(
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
			if len(pins) == 0 {
				cmd.Println("No TOFU tool pins recorded.")
				return nil
			}
			for _, p := range pins {
				hashShort := p.CanonicalHash
				if len(hashShort) > 12 {
					hashShort = hashShort[:12]
				}
				cmd.Printf("%-32s status=%-11s tier=%-19s sink=%-5v hash=%s",
					p.Upstream+"__"+p.Tool, p.Status, p.Tier, p.ExfilSink, hashShort)
				if p.QuarantineReason != "" {
					cmd.Printf("  (%s)", p.QuarantineReason)
				}
				cmd.Println()
			}
			return nil
		},
	}

	trustCmd := &cobra.Command{
		Use:   "trust <upstream__tool>",
		Short: "Approve a quarantined tool definition",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			toolID := strings.TrimSpace(args[0])
			if toolID == "" {
				return errors.New("tool identifier must not be empty")
			}
			err := runWithOfflineFallback(
				cmd,
				func(client *control.Client) error { return client.ApproveTOFU(toolID) },
				func(st *tofu.Store) error { return st.Approve(toolID) },
			)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "trusted", "tool": toolID})
			}
			cmd.Printf("Trusted %s\n", toolID)
			return nil
		},
	}

	revokeCmd := &cobra.Command{
		Use:   "revoke <upstream__tool>",
		Short: "Quarantine a pinned tool",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			toolID := strings.TrimSpace(args[0])
			if toolID == "" {
				return errors.New("tool identifier must not be empty")
			}
			err := runWithOfflineFallback(
				cmd,
				func(client *control.Client) error { return client.RevokeTOFU(toolID) },
				func(st *tofu.Store) error { return st.Revoke(toolID) },
			)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "quarantined", "tool": toolID})
			}
			cmd.Printf("Quarantined %s\n", toolID)
			return nil
		},
	}

	var resetAllYes bool
	resetCmd := &cobra.Command{
		Use:   "reset [upstream]",
		Short: "Reset TOFU pins for an upstream (or all upstreams with --yes)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			upstream := ""
			if len(args) == 1 {
				upstream = strings.TrimSpace(args[0])
				if upstream == "" {
					return errors.New("upstream name must not be empty when specified")
				}
			} else if !resetAllYes {
				return errors.New("resetting all TOFU pins requires --yes (or specify an upstream name)")
			}
			err := runWithOfflineFallback(
				cmd,
				func(client *control.Client) error { return client.ResetTOFU(upstream) },
				func(st *tofu.Store) error { return st.Reset(upstream) },
			)
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "reset", "upstream": upstream})
			}
			if upstream == "" {
				cmd.Println("Reset all TOFU pins.")
			} else {
				cmd.Printf("Reset TOFU pins for %s.\n", upstream)
			}
			return nil
		},
	}
	resetCmd.Flags().BoolVar(&resetAllYes, "yes", false, "confirm resetting TOFU pins across all upstreams")

	cmd.AddCommand(lsCmd, trustCmd, revokeCmd, resetCmd)
	return cmd
}
