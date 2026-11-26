// Doctor file
package cli

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

// checkResult -- result of a triggered check
type checkResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// run doctor
func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Verify bwrap sandboxing, user namespaces, permissions, and config",
		RunE: func(cmd *cobra.Command, args []string) error {
			var checks []checkResult
			allOK := true

			record := func(name string, ok bool, detail string) {
				if !ok {
					allOK = false
				}
				checks = append(checks, checkResult{Name: name, OK: ok, Detail: detail})
			}

			// 1. Check bwrap binary
			bwrapPath, err := exec.LookPath("bwrap")
			if err != nil {
				record("bwrap_binary", false, "bwrap not found in PATH (install bubblewrap)")
			} else {
				record("bwrap_binary", true, bwrapPath)

				// 2. Check unprivileged user namespace execution
				trueBin, tErr := exec.LookPath("true")
				if tErr != nil {
					trueBin = "/usr/bin/true"
				}
				testCmd := exec.Command(bwrapPath, "--ro-bind", "/", "/", "--unshare-pid", "--die-with-parent", trueBin)
				if out, runErr := testCmd.CombinedOutput(); runErr != nil {
					record("bwrap_sandbox", false, fmt.Sprintf("namespace test failed: %v (%s)", runErr, string(out)))
				} else {
					record("bwrap_sandbox", true, "unprivileged PID/mount namespace functional")
				}
			}

			// 3. Check config
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				record("config_file", false, err.Error())
			} else {
				record("config_file", true, config.ExpandPath(GlobalOpts.ConfigPath))

				// 4. Check master.key permissions & vault decryption
				keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
				vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)

				info, statErr := os.Stat(keyPath)
				if statErr != nil {
					record("master_key", false, statErr.Error())
				} else if info.Mode().Perm()&0o077 != 0 {
					record("master_key", false, fmt.Sprintf("insecure permissions %o on %s (expected 0600)", info.Mode().Perm(), keyPath))
				} else {
					record("master_key", true, fmt.Sprintf("%s (0600)", keyPath))

					vault, vErr := secrets.OpenVault(keyPath, vaultPath)
					if vErr != nil {
						record("secret_vault", false, vErr.Error())
					} else if keys, lErr := vault.List(); lErr != nil {
						record("secret_vault", false, lErr.Error())
					} else {
						record("secret_vault", true, fmt.Sprintf("%d secrets decrypted OK", len(keys)))
					}
				}

				if abi := sandbox.LandlockABIVersion(); abi > 0 {
					record("landlock_abi", true, fmt.Sprintf("Linux Landlock ABI v%d available", abi))
				} else {
					record("landlock_abi", true, "Landlock unsupported on kernel (bwrap+seccomp active)")
				}

				auditKeyPath := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
				if auditKeyPath != "" {
					if aInfo, aErr := os.Stat(auditKeyPath); aErr != nil {
						record("audit_key", false, aErr.Error())
					} else if aInfo.Mode().Perm()&0o077 != 0 {
						record("audit_key", false, fmt.Sprintf("insecure permissions %o on %s (expected 0600)", aInfo.Mode().Perm(), auditKeyPath))
					} else {
						record("audit_key", true, fmt.Sprintf("%s (0600)", auditKeyPath))
					}
				}
			}

			if GlobalOpts.JSON {
				_ = PrintJSON(map[string]any{
					"healthy": allOK,
					"checks":  checks,
				})
			} else {
				for _, c := range checks {
					mark := "[OK]"
					if !c.OK {
						mark = "[FAIL]"
					}
					fmt.Printf("%-6s %-16s %s\n", mark, c.Name, c.Detail)
				}
			}

			if !allOK {
				return fmt.Errorf("one or more diagnostic checks failed")
			}
			return nil
		},
	}
}
