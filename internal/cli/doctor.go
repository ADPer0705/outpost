package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

const doctorBwrapProbeTimeout = 5 * time.Second

// checkResult represents the outcome of one diagnostic check executed by
// `outpost doctor` (`newDoctorCmd`).
type checkResult struct {
	// Name is the machine-readable check identifier
	// (for example `bwrap_binary`, `bwrap_sandbox`, `config_file`,
	// `master_key`, `secret_vault`, `landlock_abi`, `audit_key`, `audit_pub`,
	// `detector_binary`, `detector_model`, or `detector_embed_model`).
	Name string `json:"name"`
	// OK indicates whether the check succeeded or reported an informational
	// non-fatal kernel condition (such as Landlock unavailability).
	OK bool `json:"ok"`
	// Detail carries the resolved artifact path, ABI/model summary,
	// or failure diagnostic message.
	Detail string `json:"detail"`
}

// newDoctorCmd builds `outpost doctor`, verifying:
//   - host sandbox (`bwrap` binary and unprivileged user namespace execution),
//   - kernel Landlock ABI support via [sandbox.LandlockABIVersion],
//   - configuration load via [config.Load],
//   - `0600` `master.key` and `secrets.enc` perm & vault decryption
//     via [secrets.OpenVault],
//   - `0600` `audit.key` permissions and `audit.pub` existence, and
//   - ONNX detector binary/model readiness via [detector.Resolve].
//
// Registered in [NewRootCmd].
func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Verify bwrap sandboxing, user namespaces, permissions, and config",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			r := doctorReport{
				checks: []checkResult{},
				allOK:  true,
			}

			r.checkSandbox(cmd.Context())
			r.checkLandlock()

			cfg, err := config.Load(GlobalOpts.ConfigPath)
			if err != nil {
				r.record("config_file", false, err.Error())
				r.record("downstream_checks", false, "secrets, audit, and detector checks skipped due to config load error")
			} else {
				cfgPath := config.ExpandPath(GlobalOpts.ConfigPath)
				r.record("config_file", true, cfgPath)
				if detail, ok := checkStrictDirPerms(filepath.Dir(cfgPath)); !ok {
					r.record("config_dir", false, detail)
				} else {
					r.record("config_dir", true, detail)
				}
				if detail, ok := checkStrictFilePerms(cfgPath); !ok {
					r.record("config_perms", false, detail)
				} else {
					r.record("config_perms", true, detail)
				}
				r.checkSecrets(cfg)
				r.checkAuditKeys(cfg)
				r.checkDetector(cfg)
			}

			if GlobalOpts.JSON {
				if err := printJSONTo(cmd.OutOrStdout(), map[string]any{
					"healthy": r.allOK,
					"checks":  r.checks,
				}); err != nil {
					return err
				}
			} else {
				for _, c := range r.checks {
					mark := "[OK]"
					if !c.OK {
						mark = "[FAIL]"
					}
					cmd.Printf("%-6s %-20s %s\n", mark, c.Name, c.Detail)
				}
			}

			if !r.allOK {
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

type doctorReport struct {
	checks []checkResult
	allOK  bool
}

func (r *doctorReport) record(name string, ok bool, detail string) {
	if !ok {
		r.allOK = false
	}
	r.checks = append(r.checks, checkResult{Name: name, OK: ok, Detail: detail})
}

func (r *doctorReport) checkSandbox(ctx context.Context) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		r.record("bwrap_binary", false, "bwrap not found in PATH (install bubblewrap)")
		return
	}
	r.record("bwrap_binary", true, bwrapPath)

	trueBin, tErr := exec.LookPath("true")
	if tErr != nil {
		trueBin = "/usr/bin/true"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, doctorBwrapProbeTimeout)
	defer cancel()

	testCmd := exec.CommandContext(probeCtx, bwrapPath, "--ro-bind", "/", "/", "--unshare-pid", "--die-with-parent", trueBin)
	if out, runErr := testCmd.CombinedOutput(); runErr != nil {
		r.record("bwrap_sandbox", false, fmt.Sprintf("namespace test failed: %v (%s)", runErr, strings.TrimSpace(string(out))))
		return
	}
	r.record("bwrap_sandbox", true, "unprivileged PID/mount namespace functional")
}

func (r *doctorReport) checkLandlock() {
	if abi := sandbox.LandlockABIVersion(); abi > 0 {
		r.record("landlock_abi", true, fmt.Sprintf("Linux Landlock ABI v%d available", abi))
		return
	}
	r.record("landlock_abi", true, "WARN: Landlock unsupported on kernel (bwrap+seccomp active; Landlock VFS defense-in-depth unavailable)")
}

func (r *doctorReport) checkSecrets(cfg *config.Config) {
	keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
	vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)

	if dirDetail, dirOK := checkStrictDirPerms(filepath.Dir(keyPath)); !dirOK {
		r.record("secrets_dir", false, dirDetail)
	} else {
		r.record("secrets_dir", true, dirDetail)
	}

	detail, ok := checkStrictFilePerms(keyPath)
	r.record("master_key", ok, detail)
	if !ok {
		return
	}

	if vDetail, vPermOK := checkStrictFilePerms(vaultPath); !vPermOK {
		r.record("secret_vault", false, vDetail)
		return
	}

	vault, vErr := secrets.OpenVault(keyPath, vaultPath)
	if vErr != nil {
		r.record("secret_vault", false, vErr.Error())
		return
	}
	keys, lErr := vault.List()
	if lErr != nil {
		r.record("secret_vault", false, lErr.Error())
		return
	}
	r.record("secret_vault", true, fmt.Sprintf("%d secrets decrypted OK", len(keys)))
}

func (r *doctorReport) checkAuditKeys(cfg *config.Config) {
	if !config.BoolVal(cfg.Security.AuditSign.Enabled, true) {
		return
	}

	masterDir := ""
	if cfg.Secrets.MasterKeyPath != "" {
		masterDir = filepath.Dir(config.ExpandPath(cfg.Secrets.MasterKeyPath))
	}

	auditKeyPath := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
	if auditKeyPath == "" && masterDir != "" {
		auditKeyPath = filepath.Join(masterDir, "audit.key")
	}
	if auditKeyPath == "" {
		r.record("audit_key", false, "audit signing enabled but private_key_path and master_key_path are empty")
	} else {
		detail, ok := checkStrictFilePerms(auditKeyPath)
		r.record("audit_key", ok, detail)
	}

	auditPubPath := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
	if auditPubPath == "" && masterDir != "" {
		auditPubPath = filepath.Join(masterDir, "audit.pub")
	}
	if auditPubPath == "" {
		r.record("audit_pub", false, "audit signing enabled but public_key_path and master_key_path are empty")
		return
	}
	pubInfo, pubErr := os.Stat(auditPubPath)
	if pubErr != nil {
		r.record("audit_pub", false, pubErr.Error())
		return
	}
	if pubInfo.IsDir() {
		r.record("audit_pub", false, fmt.Sprintf("%s is a directory (expected public key file)", auditPubPath))
		return
	}
	r.record("audit_pub", true, auditPubPath)
}

func (r *doctorReport) checkDetector(cfg *config.Config) {
	if !cfg.Security.Detector.Enabled {
		return
	}

	bin := detector.ResolveBinaryPath(cfg.Security.Detector.BinaryPath)
	if resolvedBin, binErr := exec.LookPath(bin); binErr != nil {
		r.record("detector_binary", false, fmt.Sprintf("detector binary %q not executable: %v", bin, binErr))
	} else {
		r.record("detector_binary", true, resolvedBin)
	}

	modelDir := config.ExpandPath(cfg.Security.Detector.ModelDir)
	embDir := config.ExpandPath(cfg.Security.Detector.EmbedModelDir)
	explicitClassifier := strings.TrimSpace(cfg.Security.Detector.Model) != "" || strings.TrimSpace(cfg.Security.Detector.Variant) != "" || modelDir != ""
	res, resolveErr := detector.Resolve(cfg.Security.Detector.Model, cfg.Security.Detector.Variant, modelDir)
	if resolveErr == nil {
		r.record("detector_model", true, fmt.Sprintf("%s (%s) in %s", res.Model.ID, res.Variant.Name, res.Dir))
	} else if explicitClassifier || embDir == "" {
		r.record("detector_model", false, resolveErr.Error())
	} else {
		r.record("detector_model", true, fmt.Sprintf("classifier not installed; using embed_model_dir %s", embDir))
	}

	if embDir != "" {
		embModel := filepath.Join(embDir, "model.onnx")
		embTok := filepath.Join(embDir, "tokenizer.json")
		if err := checkNonEmptyRegularFile(embModel); err != nil {
			r.record("detector_embed_model", false, fmt.Sprintf("invalid embed model %s: %v", embModel, err))
		} else if err := checkNonEmptyRegularFile(embTok); err != nil {
			r.record("detector_embed_model", false, fmt.Sprintf("invalid embed tokenizer %s: %v", embTok, err))
		} else {
			r.record("detector_embed_model", true, embDir)
		}
	}
}

func checkNonEmptyRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if info.Size() <= 0 {
		return errors.New("file is empty")
	}
	return nil
}

func checkStrictDirPerms(dir string) (string, bool) {
	info, err := os.Stat(dir)
	if err != nil {
		return err.Error(), false
	}
	if !info.IsDir() {
		return fmt.Sprintf("%s is not a directory", dir), false
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Sprintf("insecure permissions %04o on directory %s (expected 0700)", perm, dir), false
	}
	return fmt.Sprintf("%s (%04o)", dir, info.Mode().Perm()), true
}

func checkStrictFilePerms(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return err.Error(), false
	}
	if !info.Mode().IsRegular() {
		return fmt.Sprintf("%s is not a regular file", path), false
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Sprintf("insecure permissions %04o on %s (expected 0600)", perm, path), false
	}
	return fmt.Sprintf("%s (%04o)", path, info.Mode().Perm()), true
}
