package cli

import (
	"fmt"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/spf13/cobra"
)

func newApprovalsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "Inspect pending HITL approval requests",
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List pending HITL approvals",
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			list, err := client.ListApprovals()
			if err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]any{"approvals": list})
			}
			if len(list) == 0 {
				fmt.Println("No pending approvals.")
				return nil
			}
			for _, a := range list {
				otpNote := ""
				if a.RequiresOTP {
					otpNote = " [OTP REQUIRED]"
				}
				fmt.Printf("%-16s [%s] %s__%s tier=%s%s\n  reason: %s\n  args:   %s\n",
					a.ID, a.ClientID, a.Upstream, a.Tool, a.Tier, otpNote, a.Reason, a.RedactedArgs)
			}
			return nil
		},
	}

	cmd.AddCommand(lsCmd)
	return cmd
}

func newApproveCmd() *cobra.Command {
	var otp string
	cmd := &cobra.Command{
		Use:   "approve <approval-id>",
		Short: "Approve a suspended HITL tool call",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.DecideApproval(args[0], true, otp, ""); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "approved", "id": args[0]})
			}
			fmt.Printf("Approved %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&otp, "otp", "", "6-digit TOTP code for TIER_3_DESTRUCTIVE operations")
	return cmd
}

func newDenyCmd() *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "deny <approval-id>",
		Short: "Deny a suspended HITL tool call",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := control.NewClient(GlobalOpts.SocketPath)
			if err := client.DecideApproval(args[0], false, "", reason); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "denied", "id": args[0]})
			}
			fmt.Printf("Denied %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "optional denial reason")
	return cmd
}

func newTOTPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "totp",
		Short: "Manage RFC 6238 TOTP second-factor secrets for destructive HITL approvals",
	}

	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Generate and store a new TOTP secret in the encrypted vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			secret, err := hitl.GenerateTOTPSecret()
			if err != nil {
				return err
			}
			if err := vault.Set(hitl.VaultTOTPKey, secret); err != nil {
				return err
			}
			uri := hitl.FormatOTPAuthURI(secret, "admin")
			if GlobalOpts.JSON {
				return PrintJSON(map[string]string{"status": "initialized", "secret": secret, "otpauth_uri": uri})
			}
			fmt.Printf("Stored TOTP secret in vault under %s\n", hitl.VaultTOTPKey)
			fmt.Printf("Secret (Base32): %s\n", secret)
			fmt.Printf("OTPAuth URI:     %s\n", uri)
			return nil
		},
	}

	cmd.AddCommand(initCmd)
	return cmd
}
