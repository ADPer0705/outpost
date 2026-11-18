package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show live daemon and upstream status",
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			st, err := client.Status()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(st)
			}

			fmt.Printf("Outpost %s  (PID %d, uptime %ds)\n", st.Version, st.PID, st.UptimeSec)
			fmt.Printf("Ingress: http://%s\n", st.ListenAddr)
			fmt.Printf("Socket:  %s\n\n", st.SocketPath)
			if len(st.Upstreams) == 0 {
				fmt.Println("No upstreams configured.")
				return nil
			}
			for _, u := range st.Upstreams {
				fmt.Printf("  %-18s %-16s state=%-12s tools=%d restarts=%d\n",
					u.Name, u.Transport, u.State, u.ToolCount, u.RestartCount)
			}
			return nil
		},
	}
}
