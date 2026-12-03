package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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
			if lines < 0 {
				return errors.New("--lines must be >= 0")
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			if !GlobalOpts.JSON && lines > 100 {
				cmd.PrintErrln("note: live daemon ring buffer holds at most 100 recent entries")
			}
			out := cmd.OutOrStdout()
			client := control.NewClient(sock)
			err = client.StreamAudit(ctx, lines, follow, func(ev audit.Event) error {
				if GlobalOpts.JSON {
					return printJSONTo(out, ev)
				}
				ts := ev.Timestamp.Local().Format("15:04:05.000")
				qualified := ev.Method
				switch {
				case ev.Upstream != "" && ev.Tool != "":
					qualified = ev.Upstream + "__" + ev.Tool
				case ev.Upstream != "":
					qualified = ev.Upstream
				case ev.Tool != "":
					qualified = ev.Tool
				}
				if ev.Reason != "" {
					cmd.Printf("%s  %-7s  [%-14s]  %-32s (%dms)  %s\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs, ev.Reason)
				} else {
					cmd.Printf("%s  %-7s  [%-14s]  %-32s (%dms)\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs)
				}
				return nil
			})
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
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
			resolvedLog := config.ExpandPath(strings.TrimSpace(logFile))
			resolvedPub := config.ExpandPath(strings.TrimSpace(pubFile))

			if resolvedLog == "" || resolvedPub == "" {
				cfg, err := config.Load(GlobalOpts.ConfigPath)
				if err != nil {
					return err
				}
				if resolvedLog == "" {
					resolvedLog = config.ExpandPath(cfg.Observability.AuditLog)
				}
				if resolvedPub == "" {
					resolvedPub = config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
					if resolvedPub == "" && strings.TrimSpace(cfg.Secrets.MasterKeyPath) != "" {
						resolvedPub = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath)), "audit.pub")
					}
				}
			}

			if resolvedLog == "" {
				return errors.New("audit log path not configured (pass --file or set observability.audit_log)")
			}
			if resolvedPub == "" {
				return errors.New("audit public key path not configured (pass --pub or set security.audit_sign.public_key_path)")
			}

			pub, err := audit.LoadPublicKey(resolvedPub)
			if err != nil {
				return err
			}
			count, err := audit.VerifyChain(resolvedLog, pub)
			if err != nil {
				if GlobalOpts.JSON {
					if jErr := printJSONTo(cmd.OutOrStdout(), map[string]any{"valid": false, "verified_events": count, "error": err.Error()}); jErr != nil {
						return fmt.Errorf("%w (write json: %w)", err, jErr)
					}
					return &ExitError{Code: 1, Err: err, Silent: true}
				}
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"valid": true, "empty": count == 0, "verified_events": count, "file": resolvedLog})
			}
			if count == 0 {
				cmd.Printf("Warning: audit log %s is empty (0 events verified)\n", resolvedLog)
				return nil
			}
			cmd.Printf("Audit chain verified OK (%d events in %s)\n", count, resolvedLog)
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&logFile, "file", "", "path to audit.jsonl (defaults to config observability.audit_log)")
	verifyCmd.Flags().StringVar(&pubFile, "pub", "", "path to Ed25519 audit.pub (defaults to config security.audit_sign.public_key_path)")

	cmd.AddCommand(tailCmd, verifyCmd)
	return cmd
}
