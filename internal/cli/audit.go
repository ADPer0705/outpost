package cli

import (
	"fmt"
	"os/signal"
	"syscall"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect or stream live MCP execution audit events",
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
					fmt.Printf("%s  %-5s  [%-14s]  %-32s (%dms)  %s\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs, ev.Reason)
				} else {
					fmt.Printf("%s  %-5s  [%-14s]  %-32s (%dms)\n",
						ts, ev.Verdict, ev.ClientID, qualified, ev.DurationMs)
				}
				return nil
			})
		},
	}

	tailCmd.Flags().IntVarP(&lines, "lines", "n", 20, "number of historical entries to show")
	tailCmd.Flags().BoolVarP(&follow, "follow", "f", false, "stream new audit events in real time")

	cmd.AddCommand(tailCmd)
	return cmd
}
