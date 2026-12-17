package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// === Constants ===============================================================

// maxSecretBytes bounds secret values read from CLI args, TTYs, and piped stdin
// to 1 MiB so oversized inputs fail before encrypting into the vault.
const maxSecretBytes = 1024 * 1024

// === Commands ================================================================

// newSecretCmd builds `outpost secret` (`set <name> [value]`, `ls`,
// `rm <name>`), storing, listing, and deleting user entries in the AES-256-GCM
// encrypted vault via [openConfiguredVault]. Registered in [NewRootCmd].
func newSecretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "secret",
		GroupID: "access",
		Short:   "Manage encrypted secrets in the Outpost vault",
	}
	cmd.AddCommand(newSecretSetCmd(), newSecretLsCmd(), newSecretRmCmd())
	return cmd
}

// newSecretSetCmd builds `outpost secret set <name> [value]`, validating the
// name before opening the vault and reading either the positional value or
// stdin (masking TTY echo when interactive).
func newSecretSetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "set <name> [value]",
		Short: "Store an encrypted secret (reads from stdin if value is omitted)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := validateUserSecretName(name); err != nil {
				return err
			}

			var (
				val   string
				vault *secrets.Vault
				err   error
			)
			if len(args) == 2 {
				val = args[1]
				if val == "" {
					return errors.New("secret value must not be empty")
				}
				if len(val) > maxSecretBytes {
					return errors.New("secret value exceeds 1 MiB limit")
				}
				cmd.PrintErrln(
					"warning: passing secret values as CLI arguments exposes them in " +
						"process listings and shell history; omit [value] to read from stdin",
				)
				vault, err = openConfiguredVault()
				if err != nil {
					return err
				}
			} else {
				vault, err = openConfiguredVault()
				if err != nil {
					return err
				}
				val, err = readSecretStdin(cmd)
				if err != nil {
					return err
				}
				if val == "" {
					return errors.New("secret value must not be empty")
				}
			}

			if err := vault.Set(name, val); err != nil {
				return err
			}

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "stored",
					"name":   name,
					"ref":    secrets.SecretPrefix + name,
				})
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Stored secret %q (reference as %s%s)\n",
				name,
				secrets.SecretPrefix,
				name,
			)
			return err
		},
	}
}

// newSecretLsCmd builds `outpost secret ls`, printing user-managed secret names
// from the configured vault while hiding internal [secrets.ReservedPrefix]
// entries.
func newSecretLsCmd() *cobra.Command {
	return &cobra.Command{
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
			slices.Sort(visible)

			if GlobalOpts.JSON {
				return printJSONTo(cmd.OutOrStdout(), map[string]any{"secrets": visible})
			}
			return printSecretsText(cmd.OutOrStdout(), visible)
		},
	}
}

// newSecretRmCmd builds `outpost secret rm <name>`, validating that the target
// is a non-reserved user key before deleting it from the configured vault.
func newSecretRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "rm <name>",
		Short:             "Remove a secret from the vault",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeSecretNames,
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
				return printJSONTo(cmd.OutOrStdout(), map[string]string{
					"status": "deleted",
					"name":   args[0],
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted secret %q\n", args[0])
			return err
		},
	}
}

// === Helpers =================================================================

// openConfiguredVault loads [GlobalOpts].ConfigPath via [config.Load], expands
// trimmed Secrets.MasterKeyPath and Secrets.VaultPath via [config.ExpandPath],
// and opens the AES-256-GCM [secrets.Vault]. Used by [newSecretCmd],
// [newApprovalCmd], and shell completion helpers.
func openConfiguredVault() (*secrets.Vault, error) {
	cfg, err := config.Load(GlobalOpts.ConfigPath)
	if err != nil {
		return nil, err
	}
	return secrets.OpenVault(
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath)),
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.VaultPath)),
	)
}

// validateUserSecretName verifies that name matches [secrets.ValidateName] and
// does not carry [secrets.ReservedPrefix] (`__outpost_*`).
func validateUserSecretName(name string) error {
	if err := secrets.ValidateName(name); err != nil {
		return err
	}
	if secrets.IsReservedName(name) {
		return fmt.Errorf("secret name %q is reserved for internal Outpost use", name)
	}
	return nil
}

// readSecretStdin reads a single masked line up to [maxSecretBytes] when stdin
// is an interactive TTY (restoring terminal echo even on SIGINT/SIGTERM) or up
// to [maxSecretBytes] from piped stdin (preserving multiline secrets while
// stripping a single trailing CRLF/LF).
func readSecretStdin(cmd *cobra.Command) (string, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok && f != nil {
		fd := int(f.Fd())
		if termios, tErr := unix.IoctlGetTermios(fd, unix.TCGETS); tErr == nil {
			masked := *termios
			masked.Lflag &^= unix.ECHO
			if setErr := unix.IoctlSetTermios(fd, unix.TCSETS, &masked); setErr == nil {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Secret value: ")

				var restoreOnce sync.Once
				restore := func() {
					restoreOnce.Do(func() {
						_ = unix.IoctlSetTermios(fd, unix.TCSETS, termios)
						_, _ = fmt.Fprintln(cmd.ErrOrStderr())
					})
				}

				sigCh := make(chan os.Signal, 2)
				done := make(chan struct{})
				sigDone := make(chan struct{})
				signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
				go func() {
					defer close(sigDone)
					select {
					case sig := <-sigCh:
						restore()
						signal.Reset(sig)
						if p, pErr := os.FindProcess(os.Getpid()); pErr == nil {
							_ = p.Signal(sig)
						}
					case <-done:
					}
				}()
				defer func() {
					signal.Stop(sigCh)
					close(done)
					<-sigDone
					restore()
				}()

				return readMaskedTTYLine(in)
			}
		}
	}

	data, err := io.ReadAll(io.LimitReader(in, maxSecretBytes+3))
	if err != nil {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	val := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if len(val) > maxSecretBytes {
		return "", errors.New("secret value exceeds 1 MiB limit")
	}
	return val, nil
}

// readMaskedTTYLine reads a single line from an interactive TTY up to
// [maxSecretBytes], stripping a single trailing CRLF/LF.
func readMaskedTTYLine(r io.Reader) (string, error) {
	reader := bufio.NewReader(io.LimitReader(r, maxSecretBytes+3))
	line, err := reader.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	val := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(val) > maxSecretBytes {
		return "", errors.New("secret value exceeds 1 MiB limit")
	}
	return val, nil
}

// printSecretsText renders secret names in plain-text format for `outpost
// secret ls`.
func printSecretsText(w io.Writer, names []string) error {
	if len(names) == 0 {
		_, err := fmt.Fprintln(w, "No secrets stored.")
		return err
	}
	for _, k := range names {
		if _, err := fmt.Fprintf(w, "%s\t(%s%s)\n", k, secrets.SecretPrefix, k); err != nil {
			return err
		}
	}
	return nil
}
