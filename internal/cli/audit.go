package cli

import (
	"fmt"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect, stream, or cryptographically verify MCP execution audit events",
	}

	var (
		lines  int
		follow bool
	)

	tailCmd := &cobra.Command{
		Use:   "tail",
		Short: "Print recent audit entries or follow live tool calls",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			client := control.NewClient(GlobalOpts.SocketPath)
			return client.StreamAudit(ctx, lines, follow, func(ev audit.Event) error {
				if GlobalOpts.JSON {
					return PrintJSON(ev)
				}
				ts := ev.Timestamp.Local().Format("15:04:05.000")
				qualified := ev.Upstream + "__" + ev.Tool
				if ev.Reason != "" {
					fmt.Printf("%s  %-7s  [%-14s]  %-32s (%dms)  %s\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs, ev.Reason)
				} else {
					fmt.Printf("%s  %-7s  [%-14s]  %-32s (%dms)\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs)
				}
				return nil
			})
		},
	}

	tailCmd.Flags().IntVarP(&lines, "lines", "n", 20, "number of historical entries to show")
	tailCmd.Flags().BoolVarP(&follow, "follow", "f", false, "stream new audit events in real time")

	var (
		logFile string
		pubFile string
	)
	verifyCmd := &cobra.Command{
		Use:   "verify",
		Short: "Cryptographically verify Ed25519 signatures and hash chain of audit.jsonl",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil && (logFile == "" || pubFile == "") {
				return err
			}
			if logFile == "" && cfg != nil {
				logFile = config.ExpandPath(cfg.Observability.AuditLog)
			}
			if pubFile == "" && cfg != nil {
				pubFile = config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
				if pubFile == "" && cfg.Secrets.MasterKeyPath != "" {
					pubFile = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath)), "audit.pub")
				}
			}

			pub, err := audit.LoadPublicKey(pubFile)
			if err != nil {
				return err
			}
			count, err := audit.VerifyChain(logFile, pub)
			if err != nil {
				if GlobalOpts.JSON {
					_ = PrintJSON(map[string]any{"valid": false, "verified_events": count, "error": err.Error()})
				}
				return err
			}

			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"valid": true, "verified_events": count, "file": logFile})
			}
			fmt.Printf("Audit chain verified OK (%d events in %s)\n", count, logFile)
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&logFile, "file", "", "path to audit.jsonl (defaults to config observability.audit_log)")
	verifyCmd.Flags().StringVar(&pubFile, "pub", "", "path to Ed25519 audit.pub (defaults to config security.audit_sign.public_key_path)")

	cmd.AddCommand(tailCmd, verifyCmd)
	return cmd
}
