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

// === Constants ===============================================================

// auditRingBufferCap mirrors the daemon's in-memory audit tail ring capacity.
const auditRingBufferCap = 100

// === Commands ================================================================

// newAuditCmd builds `outpost audit` with `tail [-n] [-f]` (live/buffered
// audit log streaming via [control.Client.StreamAudit] over
// [resolveSocketPath], cancelling cleanly on `SIGINT`/`SIGTERM`) and
// `verify [--file] [--pub]` (offline Ed25519 signature and hash-chain
// verification via [audit.LoadPublicKey] and [audit.VerifyChain]). Registered
// in [NewRootCmd].
func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "audit",
		GroupID: "runtime",
		Short:   "Inspect, stream, or cryptographically verify MCP execution audit events",
	}
	cmd.AddCommand(newAuditTailCmd(), newAuditVerifyCmd())
	return cmd
}

// newAuditTailCmd builds `outpost audit tail`, validating `-n`/`--lines`,
// closing the short-lived control client, and streaming historical or live
// audit events until completion or `SIGINT`/`SIGTERM`.
func newAuditTailCmd() *cobra.Command {
	var (
		lines  int
		follow bool
	)

	cmd := &cobra.Command{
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
			if !GlobalOpts.JSON && lines > auditRingBufferCap {
				cmd.PrintErrf(
					"note: live daemon ring buffer holds at most %d recent entries\n",
					auditRingBufferCap,
				)
			}

			out := cmd.OutOrStdout()
			client := control.NewClient(sock)
			defer client.Close()

			err = client.StreamAudit(ctx, lines, follow, func(ev audit.Event) error {
				if GlobalOpts.JSON {
					return printJSONTo(out, ev)
				}
				_, wErr := fmt.Fprintln(out, formatAuditEventLine(ev))
				return wErr
			})
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		},
	}

	cmd.Flags().IntVarP(&lines, "lines", "n", 20, "number of historical entries to show")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "stream new audit events in real time")
	return cmd
}

// newAuditVerifyCmd builds `outpost audit verify`, resolving log and public
// key paths from explicit flags or `outpost.yaml` and verifying the Ed25519
// hash chain via [audit.VerifyChain].
func newAuditVerifyCmd() *cobra.Command {
	var (
		logFile string
		pubFile string
	)

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Cryptographically verify Ed25519 signatures and hash chain of audit.jsonl",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedLog, resolvedPub, err := resolveAuditVerifyPaths(cmd, logFile, pubFile)
			if err != nil {
				return err
			}

			pub, err := audit.LoadPublicKey(resolvedPub)
			if err != nil {
				return err
			}
			count, err := audit.VerifyChain(resolvedLog, pub)
			if err != nil {
				if GlobalOpts.JSON {
					jErr := printJSONTo(cmd.OutOrStdout(), map[string]any{
						"valid":           false,
						"verified_events": count,
						"file":            resolvedLog,
						"error":           err.Error(),
					})
					if jErr != nil {
						return fmt.Errorf("%w (write json: %w)", err, jErr)
					}
					return &ExitError{Code: 1, Err: err}
				}
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{
					"valid":           true,
					"empty":           count == 0,
					"verified_events": count,
					"file":            resolvedLog,
				})
			}
			if count == 0 {
				cmd.Printf("Warning: audit log %s is empty (0 events verified)\n", resolvedLog)
				return nil
			}
			cmd.Printf("Audit chain verified OK (%d events in %s)\n", count, resolvedLog)
			return nil
		},
	}

	cmd.Flags().StringVar(
		&logFile,
		"file",
		"",
		"path to audit.jsonl (defaults to config observability.audit_log)",
	)
	cmd.Flags().StringVar(
		&pubFile,
		"pub",
		"",
		"path to Ed25519 audit.pub (defaults to config security.audit_sign.public_key_path)",
	)
	return cmd
}

// === Helpers =================================================================

// resolveAuditVerifyPaths determines the audit log and Ed25519 public key
// paths from explicit `--file`/`--pub` flags or [GlobalOpts].ConfigPath.
func resolveAuditVerifyPaths(
	cmd *cobra.Command,
	logFile, pubFile string,
) (string, string, error) {
	resolvedLog := config.ExpandPath(strings.TrimSpace(logFile))
	resolvedPub := config.ExpandPath(strings.TrimSpace(pubFile))

	if cmd != nil && cmd.Flags().Changed("file") && resolvedLog == "" {
		return "", "", errors.New("--file must not be empty")
	}
	if cmd != nil && cmd.Flags().Changed("pub") && resolvedPub == "" {
		return "", "", errors.New("--pub must not be empty")
	}

	if resolvedLog == "" || resolvedPub == "" {
		cfg, err := config.Load(GlobalOpts.ConfigPath)
		if err != nil {
			return "", "", err
		}
		if resolvedLog == "" {
			resolvedLog = config.ExpandPath(strings.TrimSpace(cfg.Observability.AuditLog))
		}
		if resolvedPub == "" {
			pubCfg := strings.TrimSpace(cfg.Security.AuditSign.PublicKeyPath)
			resolvedPub = config.ExpandPath(pubCfg)
			masterKey := config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath))
			if resolvedPub == "" && masterKey != "" {
				resolvedPub = filepath.Join(filepath.Dir(masterKey), "audit.pub")
			}
		}
	}

	if resolvedLog == "" {
		return "", "", errors.New(
			"audit log path not configured (pass --file or set observability.audit_log)",
		)
	}
	if resolvedPub == "" {
		return "", "", errors.New(
			"audit public key path not configured " +
				"(pass --pub or set security.audit_sign.public_key_path)",
		)
	}
	return resolvedLog, resolvedPub, nil
}

// formatAuditEventLine formats a single [audit.Event] for human-readable
// `outpost audit tail` output.
func formatAuditEventLine(ev audit.Event) string {
	ts := "--:--:--.---"
	if !ev.Timestamp.IsZero() {
		ts = ev.Timestamp.Local().Format("15:04:05.000")
	}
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
		return fmt.Sprintf(
			"%s  %-7s  [%-14s]  %-32s (%dms)  %s",
			ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs, ev.Reason,
		)
	}
	return fmt.Sprintf(
		"%s  %-7s  [%-14s]  %-32s (%dms)",
		ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs,
	)
}
