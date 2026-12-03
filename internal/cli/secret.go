package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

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
				cmd.PrintErrln("warning: passing secret values as CLI arguments exposes them in process listings and shell history; omit [value] to read from stdin")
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
			visible := make([]string, 0, len(keys))
			for _, k := range keys {
				if !secrets.IsReservedName(k) {
					visible = append(visible, k)
				}
			}
			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"secrets": visible})
			}
			if len(visible) == 0 {
				cmd.Println("No secrets stored.")
				return nil
			}
			for _, k := range visible {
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

// readSecretStdin reads a single masked line when stdin is an interactive TTY
// (restoring terminal echo even on SIGINT/SIGTERM) or up to 1 MiB from piped
// stdin (preserving multiline secrets while stripping a single trailing newline).
func readSecretStdin(cmd *cobra.Command) (string, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok {
		fd := int(f.Fd())
		if termios, tErr := unix.IoctlGetTermios(fd, unix.TCGETS); tErr == nil {
			masked := *termios
			masked.Lflag &^= unix.ECHO
			if setErr := unix.IoctlSetTermios(fd, unix.TCSETS, &masked); setErr == nil {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Secret value: ")
				sigCh := make(chan os.Signal, 2)
				done := make(chan struct{})
				signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
				go func() {
					select {
					case sig := <-sigCh:
						_ = unix.IoctlSetTermios(fd, unix.TCSETS, termios)
						_, _ = fmt.Fprintln(cmd.ErrOrStderr())
						signal.Reset(sig)
						if p, pErr := os.FindProcess(os.Getpid()); pErr == nil {
							_ = p.Signal(sig)
						}
					case <-done:
					}
				}()
				defer func() {
					close(done)
					signal.Stop(sigCh)
					_ = unix.IoctlSetTermios(fd, unix.TCSETS, termios)
					_, _ = fmt.Fprintln(cmd.ErrOrStderr())
				}()

				reader := bufio.NewReader(in)
				line, err := reader.ReadString('\n')
				if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
					return "", fmt.Errorf("read secret from stdin: %w", err)
				}
				return strings.TrimRight(line, "\r\n"), nil
			}
		}
	}

	const maxPipeSecretBytes = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(in, maxPipeSecretBytes+1))
	if err != nil {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	if len(data) > maxPipeSecretBytes {
		return "", errors.New("secret value exceeds 1 MiB limit")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}
