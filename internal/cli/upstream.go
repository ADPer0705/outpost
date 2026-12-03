package cli

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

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
			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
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
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			for _, u := range list {
				errCol := ""
				if u.LastError != "" {
					errCol = "\terror=" + u.LastError
				}
				if _, err := fmt.Fprintf(tw, "%s\t%s\tstate=%s\tpid=%d\ttools=%d\trestarts=%d%s\n",
					u.Name, u.Transport, u.State, u.PID, u.ToolCount, u.RestartCount, errCol); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}

	makeActionCmd := func(action, desc string) *cobra.Command {
		return &cobra.Command{
			Use:   action + " <name>",
			Short: desc,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				name := strings.TrimSpace(args[0])
				if name == "" {
					return errors.New("upstream name must not be empty")
				}
				sock, err := resolveSocketPath(cmd)
				if err != nil {
					return err
				}
				client := control.NewClient(sock)
				if err := client.UpstreamAction(name, action); err != nil {
					return err
				}
				if GlobalOpts.JSON {
					return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "ok", "upstream": name, "action": action})
				}
				cmd.Printf("Upstream %q: %s OK\n", name, action)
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
