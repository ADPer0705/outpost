package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// openConfiguredVault loads [GlobalOpts].ConfigPath via [config.Load], expands
// `Secrets.MasterKeyPath` and `Secrets.VaultPath` via [config.ExpandPath], and
// opens the AES-256-GCM [secrets.Vault]. Used by [newSecretCmd] and
// [newTOTPCmd].
func openConfiguredVault() (*secrets.Vault, error) {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil, err
	}
	return secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
}

// newSecretCmd builds `outpost secret` (`set <name> [value]`, `ls`,
// `rm <name>`), storing, listing, and deleting user entries in the AES-256-GCM
// encrypted vault via [openConfiguredVault].
//
// `set` validates the secret name via [secrets.ValidateName] and rejects
// [secrets.ReservedPrefix] keys (`__outpost_*`) before reading `cmd.InOrStdin()`,
// masks terminal echo on interactive TTYs when `value` is omitted, and rejects
// empty values. `ls` rejects positional arguments via [cobra.NoArgs].
// Registered in [NewRootCmd].
func newSecretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Manage encrypted secrets in the Outpost vault",
	}

	setCmd := &cobra.Command{
		Use:   "set <name> [value]",
		Short: "Store an encrypted secret (reads from stdin if value is omitted)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := validateUserSecretName(name); err != nil {
				return err
			}

			var val string
			if len(args) == 2 {
				val = args[1]
			} else {
				var err error
				val, err = readSecretStdin(cmd)
				if err != nil {
					return err
				}
			}
			if val == "" {
				return errors.New("secret value must not be empty")
			}

			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			if err := vault.Set(name, val); err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "stored", "name": name, "ref": "secret://" + name})
			}
			cmd.Printf("Stored secret %q (reference as secret://%s)\n", name, name)
			return nil
		},
	}

	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List stored secret names",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			keys, err := vault.List()
			if err != nil {
				return err
			}
			if keys == nil {
				keys = []string{}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"secrets": keys})
			}
			if len(keys) == 0 {
				cmd.Println("No secrets stored.")
				return nil
			}
			for _, k := range keys {
				cmd.Printf("%s\t(secret://%s)\n", k, k)
			}
			return nil
		},
	}

	rmCmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a secret from the vault",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateUserSecretName(args[0]); err != nil {
				return err
			}
			vault, err := openConfiguredVault()
			if err != nil {
				return err
			}
			if err := vault.Delete(args[0]); err != nil {
				return err
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{"status": "deleted", "name": args[0]})
			}
			cmd.Printf("Deleted secret %q\n", args[0])
			return nil
		},
	}

	cmd.AddCommand(setCmd, lsCmd, rmCmd)
	return cmd
}

func validateUserSecretName(name string) error {
	if err := secrets.ValidateName(name); err != nil {
		return err
	}
	if secrets.IsReservedName(name) {
		return fmt.Errorf("secret name %q is reserved for internal Outpost use", name)
	}
	return nil
}

// readSecretStdin reads a single-line secret from cmd.InOrStdin(), disabling
// terminal echo via termios when stdin is an interactive TTY and supporting
// piped input without a trailing newline (clean io.EOF after non-empty reads).
func readSecretStdin(cmd *cobra.Command) (string, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok {
		fd := int(f.Fd())
		if termios, tErr := unix.IoctlGetTermios(fd, unix.TCGETS); tErr == nil {
			masked := *termios
			masked.Lflag &^= unix.ECHO
			if setErr := unix.IoctlSetTermios(fd, unix.TCSETS, &masked); setErr == nil {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Secret value: ")
				defer func() {
					_ = unix.IoctlSetTermios(fd, unix.TCSETS, termios)
					_, _ = fmt.Fprintln(cmd.ErrOrStderr())
				}()
			}
		}
	}

	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}
