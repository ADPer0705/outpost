package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// newStatusCmd builds `outpost status`, rejecting positional arguments
// ([cobra.NoArgs]), querying [control.Client.Status] (`GET /v1/status`) via
// [resolveSocketPath], and printing either a summary table (`time.Duration`
// uptime and aligned upstream columns) or [control.DaemonStatus] JSON.
// Registered in [NewRootCmd].
func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "status",
		GroupID: "daemon",
		Short:   "Show live daemon and upstream status",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			defer client.Close()

			st, err := client.Status()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				if st.Upstreams == nil {
					st.Upstreams = []control.UpstreamStatus{}
				}
				return printJSONTo(cmd.OutOrStdout(), st)
			}
			return printStatusText(cmd, st)
		},
	}
}

// printStatusText renders daemon metadata and aligned upstream status columns.
func printStatusText(cmd *cobra.Command, st *control.DaemonStatus) error {
	uptime := time.Duration(st.UptimeSec) * time.Second
	cmd.Printf("Outpost %s  (PID %d, uptime %s)\n", st.Version, st.PID, uptime)
	ingress := strings.TrimSpace(st.ListenAddr)
	if ingress != "" && !strings.Contains(ingress, "://") {
		ingress = "http://" + ingress
	}
	cmd.Printf("Ingress: %s\n", ingress)
	cmd.Printf("Socket:  %s\n\n", st.SocketPath)
	if len(st.Upstreams) == 0 {
		cmd.Println("No upstreams configured.")
		return nil
	}

	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	for _, u := range st.Upstreams {
		errCol := ""
		if u.LastError != "" {
			errCol = "\terror=" + u.LastError
		}
		_, err := fmt.Fprintf(
			tw,
			"  %s\t%s\tstate=%s\tpid=%d\ttools=%d\trestarts=%d%s\n",
			u.Name, u.Transport, u.State, u.PID, u.ToolCount, u.RestartCount, errCol,
		)
		if err != nil {
			return err
		}
	}
	return tw.Flush()
}
