package cli

import (
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// newStatusCmd builds `outpost status`, rejecting positional arguments
// ([cobra.NoArgs]), querying [control.Client.Status] (`GET /v1/status`) over
// [resolveSocketPath], and printing either a summary table (with `time.Duration`
// uptime and aligned upstream columns) or [control.DaemonStatus] JSON.
// Registered in [NewRootCmd].
func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show live daemon and upstream status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(resolveSocketPath(cmd))
			st, err := client.Status()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), st)
			}

			uptime := time.Duration(st.UptimeSec) * time.Second
			cmd.Printf("Outpost %s  (PID %d, uptime %s)\n", st.Version, st.PID, uptime)
			cmd.Printf("Ingress: http://%s\n", st.ListenAddr)
			cmd.Printf("Socket:  %s\n\n", st.SocketPath)
			if len(st.Upstreams) == 0 {
				cmd.Println("No upstreams configured.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			for _, u := range st.Upstreams {
				if _, err := fmt.Fprintf(tw, "  %s\t%s\tstate=%s\ttools=%d\trestarts=%d\n",
					u.Name, u.Transport, u.State, u.ToolCount, u.RestartCount); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}
}
