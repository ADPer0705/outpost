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
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

// =============================================================================
// Command & category parsing
// =============================================================================

// doctorBwrapProbeTimeout bounds the Bubblewrap namespace sanity check.
const doctorBwrapProbeTimeout = 5 * time.Second

// checkResult represents the outcome of one diagnostic check executed by
// outpost doctor ([newDoctorCmd]).
type checkResult struct {
	// Name is the machine-readable check identifier (such as bwrap_binary,
	// bwrap_sandbox, config_file, secrets_dir, vault_dir, master_key,
	// secret_vault, landlock_abi, audit_key, audit_pub, or detector_model).
	Name string `json:"name"`
	// OK indicates whether the check succeeded or reported an informational
	// non-fatal kernel condition (such as Landlock unavailability).
	OK bool `json:"ok"`
	// Detail carries the resolved artifact path, ABI/model summary,
	// or failure diagnostic message.
	Detail string `json:"detail"`
}

// doctorCategories selects which diagnostic groups run during a doctor pass.
type doctorCategories struct {
	host     bool
	config   bool
	detector bool
	security bool
}

// doctorSummary counts unaccepted preflight findings by severity alongside any
// explicitly accepted waivers for JSON output and exit-status evaluation.
type doctorSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Warn     int `json:"warn"`
	Accepted int `json:"accepted,omitempty"`
}

// parseDoctorCategories parses the `--only` flag into enabled check groups,
// defaulting to all four categories when `--only` was not provided.
func parseDoctorCategories(cmd *cobra.Command, raw string) (doctorCategories, error) {
	if cmd == nil || !cmd.Flags().Changed("only") {
		return doctorCategories{
			host:     true,
			config:   true,
			detector: true,
			security: true,
		}, nil
	}
	if strings.TrimSpace(raw) == "" {
		return doctorCategories{}, errors.New(
			"--only must specify at least one category (host, config, detector, security)",
		)
	}
	var cats doctorCategories
	for _, part := range strings.Split(raw, ",") {
		cat := strings.ToLower(strings.TrimSpace(part))
		switch cat {
		case "host":
			cats.host = true
		case "config":
			cats.config = true
		case "detector":
			cats.detector = true
		case "security":
			cats.security = true
		default:
			return doctorCategories{}, fmt.Errorf(
				"invalid --only category %q (allowed: host, config, detector, security)",
				cat,
			)
		}
	}
	return cats, nil
}

// newDoctorCmd builds `outpost doctor [--strict] [--mcp-json PATH]
// [--only LIST]`, verifying host sandboxing, file permissions, vault
// integrity, audit keys, pure-Go detector readiness, and static config /
// mcp.json security findings. Registered in [NewRootCmd].
func newDoctorCmd() *cobra.Command {
	var (
		strict  bool
		mcpJSON string
		only    string
	)

	cmd := &cobra.Command{
		Use:     "doctor",
		GroupID: "getting-started",
		Short:   "Verify host sandbox, vault, keys, detector, and config security",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cats, err := parseDoctorCategories(cmd, only)
			if err != nil {
				return err
			}
			if strings.TrimSpace(mcpJSON) != "" && !cats.security {
				return errors.New("--mcp-json requires the security category")
			}

			r := doctorReport{
				checks: []checkResult{},
				allOK:  true,
			}

			if cats.host {
				r.checkSandbox(cmd.Context())
				r.checkLandlock()
			}

			var cfg *config.Config
			if cats.config || cats.detector || cats.security {
				loaded, loadErr := config.Load(GlobalOpts.ConfigPath)
				if loadErr != nil {
					r.record("config_file", false, loadErr.Error())
					if cats.config {
						r.record(
							"downstream_checks",
							false,
							"config-dependent checks skipped due to config load error",
						)
					}
				} else {
					cfg = loaded
					if cats.config {
						cfgPath := config.ExpandPath(GlobalOpts.ConfigPath)
						r.record("config_file", true, cfgPath)
						dirDetail, dirOK := checkStrictDirPerms(filepath.Dir(cfgPath))
						r.record("config_dir", dirOK, dirDetail)
						permDetail, permOK := checkStrictFilePerms(cfgPath)
						r.record("config_perms", permOK, permDetail)
						r.checkSecrets(cfg)
						r.checkAuditKeys(cfg)
					}
					if cats.detector {
						r.checkDetector(cfg)
					}
				}
			}

			findings := []preflight.Finding{}
			if cats.security {
				if cfg != nil {
					findings = append(findings, preflight.CheckConfig(cfg)...)
				}
				if strings.TrimSpace(mcpJSON) != "" {
					mcpFindings, mcpErr := preflight.CheckMCPJSON(mcpJSON)
					if mcpErr != nil {
						return mcpErr
					}
					findings = append(findings, mcpFindings...)
				}
			}

			var summary doctorSummary
			for _, f := range findings {
				if f.Accepted {
					summary.Accepted++
					continue
				}
				switch f.Severity {
				case preflight.SeverityCritical:
					summary.Critical++
				case preflight.SeverityHigh:
					summary.High++
				case preflight.SeverityWarn:
					summary.Warn++
				}
			}

			healthy := r.allOK && summary.Critical == 0 && (!strict || summary.High == 0)

			if GlobalOpts.JSON {
				if err := printJSONTo(cmd.OutOrStdout(), map[string]any{
					"healthy":  healthy,
					"checks":   r.checks,
					"findings": findings,
					"summary":  summary,
				}); err != nil {
					return err
				}
			} else {
				r.printTextReport(cmd, cats.security, findings)
			}

			if !healthy {
				failErr := errors.New(doctorFailureMessage(r.allOK, summary, strict))
				if GlobalOpts.JSON {
					return &ExitError{Code: 1, Err: failErr}
				}
				return failErr
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(
		&strict,
		"strict",
		false,
		"also exit non-zero when HIGH security findings are present",
	)
	cmd.Flags().StringVar(&mcpJSON, "mcp-json", "", "optional external mcp.json file to scan")
	cmd.Flags().StringVar(
		&only,
		"only",
		"",
		"comma-separated categories to run (host, config, detector, security)",
	)
	return cmd
}

// =============================================================================
// Diagnostic checks
// =============================================================================

// doctorReport collects individual check outcomes and tracks overall health.
type doctorReport struct {
	checks []checkResult
	allOK  bool
}

// record appends a check result and marks the report failed when ok is false.
func (r *doctorReport) record(name string, ok bool, detail string) {
	if !ok {
		r.allOK = false
	}
	r.checks = append(r.checks, checkResult{Name: name, OK: ok, Detail: detail})
}

// checkSandbox verifies `bwrap` availability and tests unprivileged PID,
// network, and mount namespace creation.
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

	testCmd := exec.CommandContext(
		probeCtx,
		bwrapPath,
		"--ro-bind", "/", "/",
		"--unshare-pid",
		"--unshare-net",
		"--die-with-parent",
		trueBin,
	)
	if out, runErr := testCmd.CombinedOutput(); runErr != nil {
		r.record(
			"bwrap_sandbox",
			false,
			fmt.Sprintf("namespace test failed: %v (%s)", runErr, strings.TrimSpace(string(out))),
		)
		return
	}
	r.record("bwrap_sandbox", true, "unprivileged PID/net/mount namespaces functional")
}

// checkLandlock probes kernel Landlock ABI availability as a non-fatal check.
func (r *doctorReport) checkLandlock() {
	if abi := sandbox.LandlockABIVersion(); abi > 0 {
		r.record("landlock_abi", true, fmt.Sprintf("Linux Landlock ABI v%d available", abi))
		return
	}
	r.record(
		"landlock_abi",
		true,
		"WARN: Landlock unsupported on kernel (bwrap+seccomp active; Landlock VFS unavailable)",
	)
}

// checkSecrets validates master key and vault directory/file permissions and
// verifies that the vault decrypts cleanly.
func (r *doctorReport) checkSecrets(cfg *config.Config) {
	keyPath := config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath))
	if keyPath == "" {
		r.record("master_key", false, "secrets.master_key_path is empty")
		return
	}

	keyDir := filepath.Dir(keyPath)
	dirDetail, dirOK := checkStrictDirPerms(keyDir)
	r.record("secrets_dir", dirOK, dirDetail)

	detail, ok := checkStrictFilePerms(keyPath)
	r.record("master_key", ok, detail)
	if !ok {
		return
	}

	vaultPath := config.ExpandPath(strings.TrimSpace(cfg.Secrets.VaultPath))
	if vaultPath == "" {
		r.record("secret_vault", false, "secrets.vault_path is empty")
		return
	}
	vaultDir := filepath.Dir(vaultPath)
	if filepath.Clean(vaultDir) != filepath.Clean(keyDir) {
		vDirDetail, vDirOK := checkStrictDirPerms(vaultDir)
		r.record("vault_dir", vDirOK, vDirDetail)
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

// checkAuditKeys verifies Ed25519 signing key paths and permissions when
// audit log signing is enabled.
func (r *doctorReport) checkAuditKeys(cfg *config.Config) {
	if !config.BoolVal(cfg.Security.AuditSign.Enabled, true) {
		return
	}

	masterDir := ""
	if strings.TrimSpace(cfg.Secrets.MasterKeyPath) != "" {
		masterDir = filepath.Dir(config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath)))
	}

	auditKeyPath := config.ExpandPath(strings.TrimSpace(cfg.Security.AuditSign.PrivateKeyPath))
	if auditKeyPath == "" && masterDir != "" {
		auditKeyPath = filepath.Join(masterDir, "audit.key")
	}
	if auditKeyPath == "" {
		r.record(
			"audit_key",
			false,
			"audit signing enabled but private_key_path and master_key_path are empty",
		)
	} else {
		detail, ok := checkStrictFilePerms(auditKeyPath)
		r.record("audit_key", ok, detail)
	}

	auditPubPath := config.ExpandPath(strings.TrimSpace(cfg.Security.AuditSign.PublicKeyPath))
	if auditPubPath == "" && masterDir != "" {
		auditPubPath = filepath.Join(masterDir, "audit.pub")
	}
	if auditPubPath == "" {
		r.record(
			"audit_pub",
			false,
			"audit signing enabled but public_key_path and master_key_path are empty",
		)
		return
	}
	pubInfo, pubErr := os.Stat(auditPubPath)
	if pubErr != nil {
		r.record("audit_pub", false, pubErr.Error())
		return
	}
	if !pubInfo.Mode().IsRegular() {
		r.record(
			"audit_pub",
			false,
			fmt.Sprintf("%s is not a regular file (expected public key file)", auditPubPath),
		)
		return
	}
	r.record("audit_pub", true, auditPubPath)
}

// checkDetector verifies that pinned weights and tokenizer artifacts resolve
// cleanly when the prompt-injection detector is enabled.
func (r *doctorReport) checkDetector(cfg *config.Config) {
	if !cfg.Security.Detector.Enabled {
		return
	}

	modelDir := config.ExpandPath(cfg.Security.Detector.ModelDir)
	res, resolveErr := detector.Resolve(modelDir)
	if resolveErr != nil {
		r.record("detector_model", false, resolveErr.Error())
		return
	}
	r.record("detector_model", true, fmt.Sprintf("%s in %s", res.Model.ID, res.Dir))
}

// =============================================================================
// Permission helpers & reporting
// =============================================================================

// printTextReport renders human-readable checks and security audit findings.
func (r *doctorReport) printTextReport(
	cmd *cobra.Command,
	showSecurity bool,
	findings []preflight.Finding,
) {
	for _, c := range r.checks {
		mark := "[OK]"
		if !c.OK {
			mark = "[FAIL]"
		}
		cmd.Printf("%-6s %-20s %s\n", mark, c.Name, c.Detail)
	}
	if !showSecurity {
		return
	}
	if len(r.checks) > 0 {
		cmd.Println()
		cmd.Println("Security Audit:")
	}
	if len(findings) == 0 {
		cmd.Println("No security issues found.")
		return
	}
	for _, f := range findings {
		if f.Accepted {
			cmd.Printf(
				"[ACCEPTED] %-26s %-32s %s (reason: %s)\n",
				f.Code, f.Target, f.Message, f.AcceptReason,
			)
			continue
		}
		cmd.Printf("[%-8s] %-26s %-32s %s\n", f.Severity, f.Code, f.Target, f.Message)
	}
}

// doctorFailureMessage summarizes why a failing doctor run exited non-zero.
func doctorFailureMessage(checksOK bool, summary doctorSummary, strict bool) string {
	switch {
	case !checksOK && summary.Critical > 0:
		return "diagnostic checks failed and critical security findings detected"
	case !checksOK && strict && summary.High > 0:
		return "diagnostic checks failed and strict high security findings detected"
	case summary.Critical > 0:
		return "critical security findings detected"
	case strict && summary.High > 0:
		return "strict doctor failed: high security findings detected"
	default:
		return "one or more diagnostic checks failed"
	}
}

// checkStrictDirPerms verifies dir exists as a directory with no group or
// world permission bits set (`0700` or stricter).
func checkStrictDirPerms(dir string) (string, bool) {
	info, err := os.Stat(dir)
	if err != nil {
		return err.Error(), false
	}
	if !info.IsDir() {
		return fmt.Sprintf("%s is not a directory", dir), false
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Sprintf(
			"insecure permissions %04o on directory %s (expected 0700)",
			perm, dir,
		), false
	}
	return fmt.Sprintf("%s (%04o)", dir, info.Mode().Perm()), true
}

// checkStrictFilePerms verifies path exists as a regular file with no group or
// world permission bits set (`0600` or stricter).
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
