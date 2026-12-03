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

// newApprovalsCmd builds `outpost approvals` (`ls`), querying
// [control.Client.ListApprovals] (`GET /v1/approvals`) over [resolveSocketPath]
// to inspect suspended HITL approval requests. Bare `outpost approvals` defaults
// to `ls`, and both reject positional arguments via [cobra.NoArgs].
// Registered in [NewRootCmd].
func newApprovalsCmd() *cobra.Command {
	listApprovals := func(cmd *cobra.Command, args []string) error {
		sock, err := resolveSocketPath(cmd)
		if err != nil {
			return err
		}
		client := control.NewClient(sock)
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
		if len(list) == 0 {
			cmd.Println("No pending approvals.")
			return nil
		}
		for _, a := range list {
			otpNote := ""
			if a.RequiresOTP {
				otpNote = " [OTP REQUIRED]"
			}
			cmd.Printf("%-16s [%s] %s__%s tier=%s%s\n  reason: %s\n  args:   %s\n",
				escapeTerminalText(a.ID),
				escapeTerminalText(a.ClientID),
				escapeTerminalText(a.Upstream),
				escapeTerminalText(a.Tool),
				escapeTerminalText(a.Tier),
				otpNote,
				escapeTerminalText(a.Reason),
				escapeTerminalText(a.RedactedArgs),
			)
		}
		return nil
	}

	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "Inspect pending HITL approval requests",
		Args:  cobra.NoArgs,
		RunE:  listApprovals,
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List pending HITL approvals",
		Args:  cobra.NoArgs,
		RunE:  listApprovals,
	}

	cmd.AddCommand(lsCmd)
	return cmd
}

// newApproveCmd builds `outpost approve <approval-id> [--otp]`, trimming
// `<approval-id>` and `--otp`, rejecting empty IDs, and forwarding an approval
// decision via [control.Client.DecideApproval] over [resolveSocketPath] (with
// optional 6-digit TOTP for `TIER_3_DESTRUCTIVE` tool calls). Registered in
// [NewRootCmd].
func newApproveCmd() *cobra.Command {
	var otp string
	cmd := &cobra.Command{
		Use:   "approve <approval-id>",
		Short: "Approve a suspended HITL tool call",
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
			if err := client.DecideApproval(approvalID, true, strings.TrimSpace(otp), ""); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "approved", "id": approvalID})
			}
			cmd.Printf("Approved %s\n", approvalID)
			return nil
		},
	}
	cmd.Flags().StringVar(&otp, "otp", "", "6-digit TOTP code for TIER_3_DESTRUCTIVE operations")
	return cmd
}

// newDenyCmd builds `outpost deny <approval-id> [--reason]`, trimming
// `<approval-id>` and `--reason`, rejecting empty IDs, and rejecting a
// suspended HITL tool call via [control.Client.DecideApproval] over
// [resolveSocketPath]. Registered in [NewRootCmd].
func newDenyCmd() *cobra.Command {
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
			if err := client.DecideApproval(approvalID, false, "", strings.TrimSpace(reason)); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "denied", "id": approvalID})
			}
			cmd.Printf("Denied %s\n", approvalID)
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "optional denial reason")
	return cmd
}

// newTOTPCmd builds `outpost totp` (`init [--force] [--account]`), rejecting
// positional arguments via [cobra.NoArgs], generating an RFC 6238 Base32 secret
// via [hitl.GenerateTOTPSecret], storing it in the configured encrypted vault
// under [hitl.VaultTOTPKey], and printing the provisioning URI from
// [hitl.FormatOTPAuthURI]. `--account` (default `"admin"`, trimmed and required
// non-empty) sets the account label embedded in the `otpauth://` URI. Refuses
// to overwrite an existing TOTP secret unless `--force` is passed. Registered
// in [NewRootCmd].
func newTOTPCmd() *cobra.Command {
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
				return fmt.Errorf("TOTP secret already exists in vault under %s (use --force to overwrite)", hitl.VaultTOTPKey)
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
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "initialized", "account": acct, "secret": secret, "otpauth_uri": uri})
			}
			cmd.Printf("Stored TOTP secret in vault under %s\n", hitl.VaultTOTPKey)
			cmd.Printf("Secret (Base32): %s\n", secret)
			cmd.Printf("OTPAuth URI:     %s\n", uri)
			return nil
		},
	}
	initCmd.Flags().BoolVar(&force, "force", false, "overwrite existing TOTP secret in the vault")
	initCmd.Flags().StringVar(&account, "account", "admin", "account label embedded in the otpauth:// provisioning URI")

	cmd.AddCommand(initCmd)
	return cmd
}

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
