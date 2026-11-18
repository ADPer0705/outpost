package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

func newUpstreamCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upstream",
		Short: "Manage running MCP upstream servers",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List configured upstreams and their live states",
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			list, err := client.Upstreams()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"upstreams": list})
			}
			for _, u := range list {
				fmt.Printf("%-18s %-16s state=%-12s pid=%-6d tools=%d\n",
					u.Name, u.Transport, u.State, u.PID, u.ToolCount)
			}
			return nil
		},
	}

	makeActionCmd := func(action, desc string) *cobra.Command {
		return &cobra.Command{
			Use:   action + " <name>",
			Short: desc,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				client := control.NewClient(GlobalOpts.SocketPath)
				if err := client.UpstreamAction(args[0], action); err != nil {
					return err
				}
				if GlobalOpts.JSON {
					return PrintJSON(map[string]string{"status": "ok", "upstream": args[0], "action": action})
				}
				fmt.Printf("Upstream %q: %s OK\n", args[0], action)
				return nil
			},
		}
	}

	cmd.AddCommand(
		lsCmd,
		makeActionCmd("start", "Start an upstream server"),
		makeActionCmd("stop", "Stop a running upstream server"),
		makeActionCmd("restart", "Restart an upstream server"),
	)
	return cmd
}
