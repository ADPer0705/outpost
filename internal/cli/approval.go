package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/spf13/cobra"
)

// === Commands ================================================================

// newApprovalCmd builds the `outpost approval` command group for managing
// Human-In-The-Loop approval requests (`ls`, `allow`, `deny`) and
// provisioning the RFC 6238 TOTP second-factor secret (`totp init`).
// Registered in [NewRootCmd].
func newApprovalCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "approval",
		GroupID: "runtime",
		Short:   "Inspect and decide pending HITL approval requests",
	}

	cmd.AddCommand(
		newApprovalLsCmd(),
		newApprovalAllowCmd(),
		newApprovalDenyCmd(),
		newApprovalTOTPCmd(),
	)
	return cmd
}

// newApprovalLsCmd builds `outpost approval ls`, listing pending HITL requests
// from the running daemon as escaped text or JSON (`{"approvals": [...]}`).
func newApprovalLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List pending HITL approvals",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			defer client.Close()

			list, err := client.ListApprovals()
			if err != nil {
				return err
			}
			if list == nil {
				list = []control.PendingApprovalView{}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"approvals": list})
			}
			return printApprovalsText(cmd, list)
		},
	}
}

// newApprovalAllowCmd builds `outpost approval allow <approval-id>`,
// approving a suspended HITL tool call with an optional `--otp` code.
func newApprovalAllowCmd() *cobra.Command {
	var otp string
	cmd := &cobra.Command{
		Use:   "allow <approval-id>",
		Short: "Allow a suspended HITL tool call",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			approvalID := strings.TrimSpace(args[0])
			if approvalID == "" {
				return errors.New("approval id must not be empty")
			}

			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			defer client.Close()

			trimmedOTP := strings.TrimSpace(otp)
			if err := client.DecideApproval(approvalID, true, trimmedOTP, ""); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "approved",
					"id":     approvalID,
				})
			}
			cmd.Printf("Allowed %s\n", approvalID)
			return nil
		},
	}
	cmd.Flags().StringVar(
		&otp,
		"otp",
		"",
		"6-digit TOTP code for TIER_3_DESTRUCTIVE operations",
	)
	return cmd
}

// newApprovalDenyCmd builds `outpost approval deny <approval-id>`, rejecting a
// suspended HITL tool call with an optional `--reason` message.
func newApprovalDenyCmd() *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "deny <approval-id>",
		Short: "Deny a suspended HITL tool call",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			approvalID := strings.TrimSpace(args[0])
			if approvalID == "" {
				return errors.New("approval id must not be empty")
			}

			sock, err := resolveSocketPath(cmd)
			if err != nil {
				return err
			}
			client := control.NewClient(sock)
			defer client.Close()

			if err := client.DecideApproval(
				approvalID,
				false,
				"",
				strings.TrimSpace(reason),
			); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "denied",
					"id":     approvalID,
				})
			}
			cmd.Printf("Denied %s\n", approvalID)
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "optional denial reason")
	return cmd
}

// newApprovalTOTPCmd builds `outpost approval totp` (`init`), generating and
// storing an RFC 6238 TOTP secret in the configured encrypted vault.
func newApprovalTOTPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "totp",
		Short: "Manage RFC 6238 TOTP second-factor secrets for destructive HITL approvals",
	}

	var (
		force   bool
		account string
	)
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Generate and store a new TOTP secret in the encrypted vault",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			acct := strings.TrimSpace(account)
			if acct == "" {
				return errors.New("account label must not be empty")
			}
			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			keys, err := vault.List()
			if err != nil {
				return err
			}
			if !force && slices.Contains(keys, hitl.VaultTOTPKey) {
				return fmt.Errorf(
					"TOTP secret already exists in vault under %s "+
						"(use --force to overwrite)",
					hitl.VaultTOTPKey,
				)
			}
			secret, err := hitl.GenerateTOTPSecret()
			if err != nil {
				return err
			}
			if err := vault.Set(hitl.VaultTOTPKey, secret); err != nil {
				return err
			}
			uri := hitl.FormatOTPAuthURI(secret, acct)
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status":      "initialized",
					"account":     acct,
					"secret":      secret,
					"otpauth_uri": uri,
				})
			}
			cmd.Printf("Stored TOTP secret in vault under %s\n", hitl.VaultTOTPKey)
			cmd.Printf("Secret (Base32): %s\n", secret)
			cmd.Printf("OTPAuth URI:     %s\n", uri)
			return nil
		},
	}
	initCmd.Flags().BoolVar(
		&force,
		"force",
		false,
		"overwrite existing TOTP secret in the vault",
	)
	initCmd.Flags().StringVar(
		&account,
		"account",
		"admin",
		"account label embedded in the otpauth:// provisioning URI",
	)

	cmd.AddCommand(initCmd)
	return cmd
}

// === Helpers =================================================================

// printApprovalsText writes sanitized pending approval entries to cmd stdout.
func printApprovalsText(
	cmd *cobra.Command,
	list []control.PendingApprovalView,
) error {
	out := cmd.OutOrStdout()
	if len(list) == 0 {
		_, err := fmt.Fprintln(out, "No pending approvals.")
		return err
	}
	for _, a := range list {
		otpNote := ""
		if a.RequiresOTP {
			otpNote = " [OTP REQUIRED]"
		}
		if _, err := fmt.Fprintf(
			out,
			"%-16s [%s] %s__%s tier=%s%s\n  reason: %s\n  args:   %s\n",
			escapeTerminalText(a.ID),
			escapeTerminalText(a.ClientID),
			escapeTerminalText(a.Upstream),
			escapeTerminalText(a.Tool),
			escapeTerminalText(a.Tier),
			otpNote,
			escapeTerminalText(a.Reason),
			escapeTerminalText(a.RedactedArgs),
		); err != nil {
			return err
		}
	}
	return nil
}

// escapeTerminalText escapes C0/C1/DEL control runes and tabs/newlines so
// untrusted approval strings cannot forge terminal output.
func escapeTerminalText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
