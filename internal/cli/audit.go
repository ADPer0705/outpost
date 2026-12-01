package cli

import (
	"context"
	"fmt"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// newAuditCmd builds `outpost audit` with `tail [-n] [-f]` (live/buffered
// audit log streaming via [control.Client.StreamAudit] over
// [resolveSocketPath], cancelling cleanly on `SIGINT`/`SIGTERM`) and
// `verify [--file] [--pub]` (offline Ed25519 signature and hash-chain
// verification via [audit.LoadPublicKey] and [audit.VerifyChain]). Registered
// in [NewRootCmd].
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
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			out := cmd.OutOrStdout()
			client := control.NewClient(resolveSocketPath(cmd))
			return client.StreamAudit(ctx, lines, follow, func(ev audit.Event) error {
				if GlobalOpts.JSON {
					return printJSONTo(out, ev)
				}
				ts := ev.Timestamp.Local().Format("15:04:05.000")
				qualified := ev.Upstream + "__" + ev.Tool
				if ev.Reason != "" {
					cmd.Printf("%s  %-7s  [%-14s]  %-32s (%dms)  %s\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs, ev.Reason)
				} else {
					cmd.Printf("%s  %-7s  [%-14s]  %-32s (%dms)\n",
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
		Args:  cobra.NoArgs,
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
					if jErr := printJSONTo(cmd.OutOrStdout(), map[string]any{"valid": false, "verified_events": count, "error": err.Error()}); jErr != nil {
						return fmt.Errorf("%w (write json: %v)", err, jErr)
					}
					return &ExitError{Code: 1, Err: err, Silent: true}
				}
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"valid": true, "verified_events": count, "file": logFile})
			}
			cmd.Printf("Audit chain verified OK (%d events in %s)\n", count, logFile)
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&logFile, "file", "", "path to audit.jsonl (defaults to config observability.audit_log)")
	verifyCmd.Flags().StringVar(&pubFile, "pub", "", "path to Ed25519 audit.pub (defaults to config security.audit_sign.public_key_path)")

	cmd.AddCommand(tailCmd, verifyCmd)
	return cmd
}
