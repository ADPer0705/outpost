package cli

import (
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// newUpstreamCmd builds `outpost upstream` (`ls`, `start`, `stop`, `restart`),
// querying [control.Client.Upstreams] (`ls`, rejecting positional arguments via
// [cobra.NoArgs] and printing `"No upstreams configured."` when empty) and
// invoking [control.Client.UpstreamAction] (`start`/`stop`/`restart`, requiring
// one `<name>` via [cobra.ExactArgs]) over [resolveSocketPath]. Registered in
// [NewRootCmd].
func newUpstreamCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upstream",
		Short: "Manage running MCP upstream servers",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List configured upstreams and their live states",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(resolveSocketPath(cmd))
			list, err := client.Upstreams()
			if err != nil {
				return err
			}
			if list == nil {
				list = []control.UpstreamStatus{}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"upstreams": list})
			}
			if len(list) == 0 {
				cmd.Println("No upstreams configured.")
				return nil
			}
			for _, u := range list {
				cmd.Printf("%-18s %-16s state=%-12s pid=%-6d tools=%d\n",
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
				client := control.NewClient(resolveSocketPath(cmd))
				if err := client.UpstreamAction(args[0], action); err != nil {
					return err
				}
				if GlobalOpts.JSON {
					return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "ok", "upstream": args[0], "action": action})
				}
				cmd.Printf("Upstream %q: %s OK\n", args[0], action)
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
