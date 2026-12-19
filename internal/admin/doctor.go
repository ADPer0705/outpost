package admin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/sandbox"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// DoctorBwrapProbeTimeout bounds the Bubblewrap namespace sanity check.
const DoctorBwrapProbeTimeout = 5 * time.Second

// =============================================================================
// Doctor Types
// =============================================================================

// CheckResult represents the outcome of one diagnostic check executed by
// RunDoctor.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// DoctorSummary counts unaccepted preflight findings by severity alongside any
// explicitly accepted waivers.
type DoctorSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Warn     int `json:"warn"`
	Accepted int `json:"accepted,omitempty"`
}

// DoctorOptions selects which diagnostic categories to execute and optional
// external mcp.json input to scan.
type DoctorOptions struct {
	Host           bool
	Config         bool
	Detector       bool
	Security       bool
	Strict         bool
	MCPJSONPath    string
	MCPJSONContent []byte
}

// DoctorResult holds all diagnostic checks, preflight findings, severity counts,
// and overall health outcome.
type DoctorResult struct {
	Healthy  bool                `json:"healthy"`
	Checks   []CheckResult       `json:"checks"`
	Findings []preflight.Finding `json:"findings"`
	Summary  DoctorSummary       `json:"summary"`
}

// =============================================================================
// Doctor & Waiver Operations
// =============================================================================

// RunDoctor executes host, config, detector, and security diagnostic checks.
// Errors from scanning mcp.json are returned directly rather than absorbed into
// Healthy: false.
func (s *Service) RunDoctor(ctx context.Context, opts DoctorOptions) (*DoctorResult, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	if !opts.Host && !opts.Config && !opts.Detector && !opts.Security {
		opts.Host = true
		opts.Config = true
		opts.Detector = true
		opts.Security = true
	}

	r := DoctorReport{
		Checks: []CheckResult{},
		AllOK:  true,
	}

	if opts.Host {
		r.CheckSandbox(ctx)
		r.CheckLandlock()
	}

	var cfg *config.Config
	if opts.Config || opts.Detector || opts.Security {
		loaded, loadErr := config.Load(s.ConfigPath)
		if loadErr != nil {
			r.Record("config_file", false, loadErr.Error())
			if opts.Config {
				r.Record(
					"downstream_checks",
					false,
					"config-dependent checks skipped due to config load error",
				)
			}
		} else {
			cfg = loaded
			if opts.Config {
				cfgPath := s.ExpandedConfigPath()
				r.Record("config_file", true, cfgPath)
				dirDetail, dirOK := checkStrictDirPerms(filepath.Dir(cfgPath))
				r.Record("config_dir", dirOK, dirDetail)
				permDetail, permOK := checkStrictFilePerms(cfgPath)
				r.Record("config_perms", permOK, permDetail)
				r.CheckSecrets(cfg)
				r.CheckAuditKeys(cfg)
			}
			if opts.Detector {
				r.CheckDetector(cfg)
			}
		}
	}

	findings := []preflight.Finding{}
	if opts.Security {
		if cfg != nil {
			findings = append(findings, preflight.CheckConfig(cfg)...)
		}
		if strings.TrimSpace(opts.MCPJSONPath) != "" || len(opts.MCPJSONContent) > 0 {
			mcpFindings, mcpErr := s.ScanMCPJSON(opts.MCPJSONPath, opts.MCPJSONContent)
			if mcpErr != nil {
				return nil, mcpErr
			}
			findings = append(findings, mcpFindings...)
		}
	}

	var summary DoctorSummary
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

	healthy := r.AllOK && summary.Critical == 0 && (!opts.Strict || summary.High == 0)
	return &DoctorResult{
		Healthy:  healthy,
		Checks:   r.Checks,
		Findings: findings,
		Summary:  summary,
	}, nil
}

// DoctorFailureMessage summarizes why a failing doctor run should exit non-zero.
func DoctorFailureMessage(res *DoctorResult, strict bool) string {
	if res == nil {
		return "one or more diagnostic checks failed"
	}
	checksOK := true
	for _, c := range res.Checks {
		if !c.OK {
			checksOK = false
			break
		}
	}
	return DoctorFailureMessageForSummary(checksOK, res.Summary, strict)
}

// DoctorFailureMessageForSummary formats a summary failure message given
// overall check status, severity counts, and strict mode.
func DoctorFailureMessageForSummary(checksOK bool, summary DoctorSummary, strict bool) string {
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

// ScanMCPJSON scans an external mcp.json file path or raw uploaded JSON bytes
// using preflight.CheckMCPJSON.
func (s *Service) ScanMCPJSON(path string, content []byte) ([]preflight.Finding, error) {
	if len(content) > 0 {
		tmp, err := os.CreateTemp("", "outpost-mcp-*.json")
		if err != nil {
			return nil, fmt.Errorf("create temp mcp.json: %w", err)
		}
		tmpPath := tmp.Name()
		defer func() { _ = os.Remove(tmpPath) }()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return nil, fmt.Errorf("chmod temp mcp.json: %w", err)
		}
		if _, err := tmp.Write(content); err != nil {
			_ = tmp.Close()
			return nil, fmt.Errorf("write temp mcp.json: %w", err)
		}
		if err := tmp.Close(); err != nil {
			return nil, fmt.Errorf("close temp mcp.json: %w", err)
		}
		findings, err := preflight.CheckMCPJSON(tmpPath)
		if err != nil {
			return nil, err
		}
		if findings == nil {
			findings = []preflight.Finding{}
		}
		return findings, nil
	}

	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("mcp.json path or content is required")
	}
	findings, err := preflight.CheckMCPJSON(trimmed)
	if err != nil {
		return nil, err
	}
	if findings == nil {
		findings = []preflight.Finding{}
	}
	return findings, nil
}

// AddAcceptedRisk adds or updates an accepted-risk waiver in
// security.accepted_risks after validating code waivability, non-wildcard target,
// and non-empty reason.
func (s *Service) AddAcceptedRisk(ar config.AcceptedRiskConfig, noReload bool) (ApplyResult, error) {
	norm := config.AcceptedRiskConfig{
		Code:   strings.ToUpper(strings.TrimSpace(ar.Code)),
		Target: strings.TrimSpace(ar.Target),
		Reason: strings.TrimSpace(ar.Reason),
	}
	if !preflight.IsWaivable(norm.Code) {
		return ApplyResult{}, fmt.Errorf("finding code %q is not waivable", norm.Code)
	}
	if norm.Target == "" || strings.Contains(norm.Target, "*") {
		return ApplyResult{}, errors.New("accepted risk target must be an exact path without wildcards")
	}
	if norm.Reason == "" {
		return ApplyResult{}, errors.New("accepted risk reason must not be empty")
	}

	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		for i, existing := range cfg.Security.AcceptedRisks {
			if strings.EqualFold(strings.TrimSpace(existing.Code), norm.Code) &&
				strings.TrimSpace(existing.Target) == norm.Target {
				cfg.Security.AcceptedRisks[i] = norm
				return nil
			}
		}
		cfg.Security.AcceptedRisks = append(cfg.Security.AcceptedRisks, norm)
		return nil
	})
}

// RemoveAcceptedRisk deletes a waiver matching (code, target) from
// security.accepted_risks.
func (s *Service) RemoveAcceptedRisk(code, target string, noReload bool) (ApplyResult, error) {
	normCode := strings.TrimSpace(code)
	normTarget := strings.TrimSpace(target)
	if normCode == "" || normTarget == "" {
		return ApplyResult{}, errors.New("accepted risk code and target must not be empty")
	}

	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		for i, existing := range cfg.Security.AcceptedRisks {
			if strings.EqualFold(strings.TrimSpace(existing.Code), normCode) &&
				strings.TrimSpace(existing.Target) == normTarget {
				cfg.Security.AcceptedRisks = slices.Delete(cfg.Security.AcceptedRisks, i, i+1)
				return nil
			}
		}
		return fmt.Errorf("accepted risk (%s, %s) not found", normCode, normTarget)
	})
}

// =============================================================================
// Diagnostic Checks
// =============================================================================

// DoctorReport accumulates diagnostic check results and tracks overall health.
type DoctorReport struct {
	Checks []CheckResult
	AllOK  bool
}

// Record appends a check result and marks AllOK false when ok is false.
func (r *DoctorReport) Record(name string, ok bool, detail string) {
	if !ok {
		r.AllOK = false
	}
	r.Checks = append(r.Checks, CheckResult{Name: name, OK: ok, Detail: detail})
}

// CheckSandbox verifies bwrap availability and tests namespace creation.
func (r *DoctorReport) CheckSandbox(ctx context.Context) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		r.Record("bwrap_binary", false, "bwrap not found in PATH (install bubblewrap)")
		return
	}
	r.Record("bwrap_binary", true, bwrapPath)

	trueBin, tErr := exec.LookPath("true")
	if tErr != nil {
		trueBin = "/usr/bin/true"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, DoctorBwrapProbeTimeout)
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
		r.Record(
			"bwrap_sandbox",
			false,
			fmt.Sprintf("namespace test failed: %v (%s)", runErr, strings.TrimSpace(string(out))),
		)
		return
	}
	r.Record("bwrap_sandbox", true, "unprivileged PID/net/mount namespaces functional")
}

// CheckLandlock probes kernel Landlock ABI availability as a non-fatal check.
func (r *DoctorReport) CheckLandlock() {
	if abi := sandbox.LandlockABIVersion(); abi > 0 {
		r.Record("landlock_abi", true, fmt.Sprintf("Linux Landlock ABI v%d available", abi))
		return
	}
	r.Record(
		"landlock_abi",
		true,
		"WARN: Landlock unsupported on kernel (bwrap+seccomp active; Landlock VFS unavailable)",
	)
}

// CheckSecrets validates master key and vault directory/file permissions and
// verifies that the vault decrypts cleanly.
func (r *DoctorReport) CheckSecrets(cfg *config.Config) {
	keyPath := config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath))
	if keyPath == "" {
		r.Record("master_key", false, "secrets.master_key_path is empty")
		return
	}

	keyDir := filepath.Dir(keyPath)
	dirDetail, dirOK := checkStrictDirPerms(keyDir)
	r.Record("secrets_dir", dirOK, dirDetail)

	detail, ok := checkStrictFilePerms(keyPath)
	r.Record("master_key", ok, detail)
	if !ok {
		return
	}

	vaultPath := config.ExpandPath(strings.TrimSpace(cfg.Secrets.VaultPath))
	if vaultPath == "" {
		r.Record("secret_vault", false, "secrets.vault_path is empty")
		return
	}
	vaultDir := filepath.Dir(vaultPath)
	if filepath.Clean(vaultDir) != filepath.Clean(keyDir) {
		vDirDetail, vDirOK := checkStrictDirPerms(vaultDir)
		r.Record("vault_dir", vDirOK, vDirDetail)
	}

	if vDetail, vPermOK := checkStrictFilePerms(vaultPath); !vPermOK {
		r.Record("secret_vault", false, vDetail)
		return
	}

	vault, vErr := secrets.OpenVault(keyPath, vaultPath)
	if vErr != nil {
		r.Record("secret_vault", false, vErr.Error())
		return
	}
	keys, lErr := vault.List()
	if lErr != nil {
		r.Record("secret_vault", false, lErr.Error())
		return
	}
	r.Record("secret_vault", true, fmt.Sprintf("%d secrets decrypted OK", len(keys)))
}

// CheckAuditKeys verifies Ed25519 signing key paths and permissions when audit
// log signing is enabled.
func (r *DoctorReport) CheckAuditKeys(cfg *config.Config) {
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
		r.Record(
			"audit_key",
			false,
			"audit signing enabled but private_key_path and master_key_path are empty",
		)
	} else {
		detail, ok := checkStrictFilePerms(auditKeyPath)
		r.Record("audit_key", ok, detail)
	}

	auditPubPath := config.ExpandPath(strings.TrimSpace(cfg.Security.AuditSign.PublicKeyPath))
	if auditPubPath == "" && masterDir != "" {
		auditPubPath = filepath.Join(masterDir, "audit.pub")
	}
	if auditPubPath == "" {
		r.Record(
			"audit_pub",
			false,
			"audit signing enabled but public_key_path and master_key_path are empty",
		)
		return
	}
	pubInfo, pubErr := os.Stat(auditPubPath)
	if pubErr != nil {
		r.Record("audit_pub", false, pubErr.Error())
		return
	}
	if !pubInfo.Mode().IsRegular() {
		r.Record(
			"audit_pub",
			false,
			fmt.Sprintf("%s is not a regular file (expected public key file)", auditPubPath),
		)
		return
	}
	r.Record("audit_pub", true, auditPubPath)
}

// CheckDetector verifies that pinned weights and tokenizer artifacts resolve
// cleanly when the prompt-injection detector is enabled.
func (r *DoctorReport) CheckDetector(cfg *config.Config) {
	if !cfg.Security.Detector.Enabled {
		return
	}

	modelDir := config.ExpandPath(cfg.Security.Detector.ModelDir)
	res, resolveErr := detector.Resolve(modelDir)
	if resolveErr != nil {
		r.Record("detector_model", false, resolveErr.Error())
		return
	}
	r.Record("detector_model", true, fmt.Sprintf("%s in %s", res.Model.ID, res.Dir))
}

// CheckStrictDirPerms verifies dir exists as a directory with no group or
// world permission bits set (0700 or stricter).
func CheckStrictDirPerms(dir string) (string, bool) {
	return checkStrictDirPerms(dir)
}

// CheckStrictFilePerms verifies path exists as a regular file with no group or
// world permission bits set (0600 or stricter).
func CheckStrictFilePerms(path string) (string, bool) {
	return checkStrictFilePerms(path)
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
		return fmt.Sprintf(
			"insecure permissions %04o on directory %s (expected 0700)",
			perm, dir,
		), false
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
