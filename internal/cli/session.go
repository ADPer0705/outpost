package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/spf13/cobra"
)

func newSessionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "session",
		Short: "Inspect and manage per-session risk FSM and taint states",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List active client sessions and their risk posture",
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			list, err := client.ListSessions()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"sessions": list})
			}
			if len(list) == 0 {
				fmt.Println("No active sessions.")
				return nil
			}
			for _, s := range list {
				fmt.Printf("%-36s client=%-14s state=%-10s risk=%3.0f untrusted=%-5v max_sens=%s\n",
					s.SessionID, s.ClientID, s.State, s.RiskScore, s.UntrustedInputIngested, s.MaxSensitivityRead)
			}
			return nil
		},
	}

	resetCmd := &cobra.Command{
		Use:   "reset <session-id>",
		Short: "Clear quarantine, monotonic risk score, and taint state for a session",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.ResetSession(args[0]); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "reset", "session_id": args[0]})
			}
			fmt.Printf("Reset session %s\n", args[0])
			return nil
		},
	}

	cmd.AddCommand(lsCmd, resetCmd)
	return cmd
}
