package cli

import (
	"fmt"
	"path/filepath"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/tofu"
	"github.com/spf13/cobra"
)

func openOfflineTOFUStore() (*tofu.Store, error) {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil, err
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
	storePath := config.ExpandPath(cfg.Security.TOFU.StorePath)
	if storePath == "" && cfg.Observability.AuditLog != "" {
		storePath = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Observability.AuditLog)), "tofu.json")
	}
	return tofu.OpenStore(storePath, hmacKey, cfg.Security.TOFU.PinNewAsQuarantined)
}

func newTOFUCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tofu",
		Short: "Inspect and manage TOFU tool pins and rug-pull quarantines",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List pinned tools and quarantine status",
		RunE: func(cmd *cobra.Command, args []string) error {
			var pins []control.TOFUPin
			client := control.NewClient(GlobalOpts.SocketPath)
			if live, err := client.ListTOFU(); err == nil {
				pins = live
			} else {
				st, err := openOfflineTOFUStore()
				if err != nil {
					return err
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
			}

			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"pins": pins})
			}
			if len(pins) == 0 {
				fmt.Println("No TOFU tool pins recorded.")
				return nil
			}
			for _, p := range pins {
				hashShort := p.CanonicalHash
				if len(hashShort) > 12 {
					hashShort = hashShort[:12]
				}
				fmt.Printf("%-32s status=%-11s tier=%-18s sink=%-5v hash=%s",
					p.Upstream+"__"+p.Tool, p.Status, p.Tier, p.ExfilSink, hashShort)
				if p.QuarantineReason != "" {
					fmt.Printf("  (%s)", p.QuarantineReason)
				}
				fmt.Println()
			}
			return nil
		},
	}

	trustCmd := &cobra.Command{
		Use:   "trust <upstream__tool>",
		Short: "Approve a quarantined tool definition",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.ApproveTOFU(args[0]); err != nil {
				st, sErr := openOfflineTOFUStore()
				if sErr != nil {
					return err
				}
				if aErr := st.Approve(args[0]); aErr != nil {
					return aErr
				}
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "trusted", "tool": args[0]})
			}
			fmt.Printf("Trusted %s\n", args[0])
			return nil
		},
	}

	revokeCmd := &cobra.Command{
		Use:   "revoke <upstream__tool>",
		Short: "Quarantine a pinned tool",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.RevokeTOFU(args[0]); err != nil {
				st, sErr := openOfflineTOFUStore()
				if sErr != nil {
					return err
				}
				if rErr := st.Revoke(args[0]); rErr != nil {
					return rErr
				}
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "quarantined", "tool": args[0]})
			}
			fmt.Printf("Quarantined %s\n", args[0])
			return nil
		},
	}

	resetCmd := &cobra.Command{
		Use:   "reset [upstream]",
		Short: "Reset TOFU pins for an upstream (or all upstreams if omitted)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			upstream := ""
			if len(args) == 1 {
				upstream = args[0]
			}
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.ResetTOFU(upstream); err != nil {
				st, sErr := openOfflineTOFUStore()
				if sErr != nil {
					return err
				}
				if rErr := st.Reset(upstream); rErr != nil {
					return rErr
				}
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "reset", "upstream": upstream})
			}
			if upstream == "" {
				fmt.Println("Reset all TOFU pins.")
			} else {
				fmt.Printf("Reset TOFU pins for %s.\n", upstream)
			}
			return nil
		},
	}

	cmd.AddCommand(lsCmd, trustCmd, revokeCmd, resetCmd)
	return cmd
}
