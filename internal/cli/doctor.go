package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

// checkResult represents the outcome of one diagnostic check executed by
// `outpost doctor` (`newDoctorCmd`).
type checkResult struct {
	// Name is the machine-readable check identifier
	// (for example `bwrap_binary`, `bwrap_sandbox`, `config_file`,
	// `master_key`, `secret_vault`, `landlock_abi`, `audit_key`,
	// `detector_binary`, `detector_model`, or `detector_embed_model`).
	Name string `json:"name"`
	// OK indicates whether the check succeeded or reported an informational
	// non-fatal kernel condition (such as Landlock unavailability).
	OK bool `json:"ok"`
	// Detail carries the resolved artifact path, ABI/model summary,
	// or failure diagnostic message.
	Detail string `json:"detail"`
}

// newDoctorCmd builds `outpost doctor`, verifying
// -- host sandbox (`bwrap` binary and unprivileged user namespace execution),
// -- kernel Landlock ABI support via [sandbox.LandlockABIVersion],
// -- configuration load via [config.Load],
// -- `0600` `master.key` and vault decryption via [secrets.OpenVault],
// -- `0600` `audit.key` permissions when audit signing is enabled, and
// -- ONNX detector binary/model readiness via [detector.Resolve]
// when `security.detector.enabled` is true.
//
// Registered in [NewRootCmd].
func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Verify bwrap sandboxing, user namespaces, permissions, and config",
		RunE: func(cmd *cobra.Command, args []string) error {
			checks := []checkResult{}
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

			// 3. Check kernel Landlock ABI unconditionally
			if abi := sandbox.LandlockABIVersion(); abi > 0 {
				record("landlock_abi", true, fmt.Sprintf("Linux Landlock ABI v%d available", abi))
			} else {
				record("landlock_abi", true, "Landlock unsupported on kernel (bwrap+seccomp active)")
			}

			// 4. Check config and config-dependent security artifacts
			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				record("config_file", false, err.Error())
			} else {
				record("config_file", true, config.ExpandPath(GlobalOpts.ConfigPath))

				// 5. Check master.key permissions & vault decryption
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

				// 6. Check Ed25519 audit signing key permissions when enabled
				if config.BoolVal(cfg.Security.AuditSign.Enabled, true) {
					auditKeyPath := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
					if auditKeyPath == "" && cfg.Secrets.MasterKeyPath != "" {
						auditKeyPath = filepath.Join(filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath)), "audit.key")
					}
					if auditKeyPath == "" {
						record("audit_key", false, "audit signing enabled but private_key_path and master_key_path are empty")
					} else if aInfo, aErr := os.Stat(auditKeyPath); aErr != nil {
						record("audit_key", false, aErr.Error())
					} else if aInfo.Mode().Perm()&0o077 != 0 {
						record("audit_key", false, fmt.Sprintf("insecure permissions %o on %s (expected 0600)", aInfo.Mode().Perm(), auditKeyPath))
					} else {
						record("audit_key", true, fmt.Sprintf("%s (0600)", auditKeyPath))
					}
				}

				// 7. Check ONNX detector readiness when enabled
				if cfg.Security.Detector.Enabled {
					bin := config.ExpandPath(cfg.Security.Detector.BinaryPath)
					if bin == "" {
						if p, lookErr := exec.LookPath("outpost-detector"); lookErr == nil {
							bin = p
						} else {
							bin = filepath.Join(".", "detector", "target", "release", "outpost-detector")
						}
					}
					if resolvedBin, binErr := exec.LookPath(bin); binErr != nil {
						record("detector_binary", false, fmt.Sprintf("detector binary %q not executable: %v", bin, binErr))
					} else {
						record("detector_binary", true, resolvedBin)
					}

					modelDir := config.ExpandPath(cfg.Security.Detector.ModelDir)
					embDir := config.ExpandPath(cfg.Security.Detector.EmbedModelDir)
					explicitClassifier := strings.TrimSpace(cfg.Security.Detector.Model) != "" || modelDir != ""
					res, resolveErr := detector.Resolve(cfg.Security.Detector.Model, cfg.Security.Detector.Variant, modelDir)
					if resolveErr == nil {
						record("detector_model", true, fmt.Sprintf("%s (%s) in %s", res.Model.ID, res.Variant.Name, res.Dir))
					} else if explicitClassifier || embDir == "" {
						record("detector_model", false, resolveErr.Error())
					} else {
						record("detector_model", true, fmt.Sprintf("classifier not installed; using embed_model_dir %s", embDir))
					}

					if embDir != "" {
						embModel := filepath.Join(embDir, "model.onnx")
						embTok := filepath.Join(embDir, "tokenizer.json")
						if _, mErr := os.Stat(embModel); mErr != nil {
							record("detector_embed_model", false, fmt.Sprintf("missing embed model %s: %v", embModel, mErr))
						} else if _, tErr := os.Stat(embTok); tErr != nil {
							record("detector_embed_model", false, fmt.Sprintf("missing embed tokenizer %s: %v", embTok, tErr))
						} else {
							record("detector_embed_model", true, embDir)
						}
					}
				}
			}

			out := cmd.OutOrStdout()
			if GlobalOpts.JSON {
				if err := printJSONTo(out, map[string]any{
					"healthy": allOK,
					"checks":  checks,
				}); err != nil {
					return err
				}
			} else {
				for _, c := range checks {
					mark := "[OK]"
					if !c.OK {
						mark = "[FAIL]"
					}
					fmt.Fprintf(out, "%-6s %-20s %s\n", mark, c.Name, c.Detail)
				}
			}

			if !allOK {
				err := fmt.Errorf("one or more diagnostic checks failed")
				if GlobalOpts.JSON {
					return &ExitError{Code: 1, Err: err, Silent: true}
				}
				return err
			}
			return nil
		},
	}
}
