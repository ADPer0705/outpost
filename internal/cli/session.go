package cli

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

// newSessionCmd builds `outpost session` (`ls`, `reset <session-id>`),
// querying [control.Client.ListSessions] and calling
// [control.Client.ResetSession] over [resolveSocketPath] to inspect or clear
// IFC risk scores, taint labels, and quarantines. Registered in [NewRootCmd].
func newSessionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "session",
		Short: "Inspect and manage per-session risk FSM and taint states",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List active client sessions and their risk posture",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			list, err := client.ListSessions()
			if err != nil {
				return err
			}
			if list == nil {
				list = []control.SessionView{}
			}
			slices.SortFunc(list, func(a, b control.SessionView) int {
				return cmp.Or(
					strings.Compare(a.SessionID, b.SessionID),
					strings.Compare(a.ClientID, b.ClientID),
					strings.Compare(a.SessionKey, b.SessionKey),
				)
			})
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"sessions": list})
			}
			if len(list) == 0 {
				cmd.Println("No active sessions.")
				return nil
			}
			for _, s := range list {
				cmd.Printf("%-36s key=%-24s client=%-14s state=%-10s risk=%3.0f untrusted=%-5v sink_calls=%d max_sens=%s\n",
					s.SessionID, s.SessionKey, s.ClientID, s.State, s.RiskScore, s.UntrustedInputIngested, s.PostUntrustedSinkCalls, s.MaxSensitivityRead)
			}
			return nil
		},
	}

	resetCmd := &cobra.Command{
		Use:   "reset <session-id>",
		Short: "Clear quarantine, monotonic risk score, and taint state for a session",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sessionID := strings.TrimSpace(args[0])
			if sessionID == "" {
				return errors.New("session id must not be empty")
			}

			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			if err := client.ResetSession(sessionID); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "reset", "session_id": sessionID})
			}
			cmd.Printf("Reset session %s\n", sessionID)
			return nil
		},
	}

	cmd.AddCommand(lsCmd, resetCmd)
	return cmd
}
