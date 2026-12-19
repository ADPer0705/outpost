package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/spf13/cobra"
)

// =============================================================================
// Command & category parsing
// =============================================================================

type checkResult = admin.CheckResult

type doctorSummary = admin.DoctorSummary

// doctorCategories selects which diagnostic groups run during a doctor pass.
type doctorCategories struct {
	host     bool
	config   bool
	detector bool
	security bool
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
// mcp.json security findings via [admin.Service.RunDoctor]. Registered in
// [NewRootCmd].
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

			res, err := newAdminService(cmd).RunDoctor(cmd.Context(), admin.DoctorOptions{
				Host:        cats.host,
				Config:      cats.config,
				Detector:    cats.detector,
				Security:    cats.security,
				Strict:      strict,
				MCPJSONPath: mcpJSON,
			})
			if err != nil {
				return err
			}

			if GlobalOpts.JSON {
				if err := printJSONTo(cmd.OutOrStdout(), res); err != nil {
					return err
				}
			} else {
				printDoctorTextReport(cmd, cats.security, res)
			}

			if !res.Healthy {
				failErr := errors.New(admin.DoctorFailureMessage(res, strict))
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
// Reporting helpers
// =============================================================================

// printDoctorTextReport renders human-readable checks and security audit
// findings.
func printDoctorTextReport(
	cmd *cobra.Command,
	showSecurity bool,
	res *admin.DoctorResult,
) {
	for _, c := range res.Checks {
		mark := "[OK]"
		if !c.OK {
			mark = "[FAIL]"
		}
		cmd.Printf("%-6s %-20s %s\n", mark, c.Name, c.Detail)
	}
	if !showSecurity {
		return
	}
	if len(res.Checks) > 0 {
		cmd.Println()
		cmd.Println("Security Audit:")
	}
	if len(res.Findings) == 0 {
		cmd.Println("No security issues found.")
		return
	}
	for _, f := range res.Findings {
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

func checkStrictDirPerms(dir string) (string, bool) {
	return admin.CheckStrictDirPerms(dir)
}

func checkStrictFilePerms(path string) (string, bool) {
	return admin.CheckStrictFilePerms(path)
}

func doctorFailureMessage(checksOK bool, summary doctorSummary, strict bool) string {
	return admin.DoctorFailureMessageForSummary(checksOK, summary, strict)
}

type doctorReport struct {
	checks []checkResult
	allOK  bool
}

func (r *doctorReport) withAdmin(fn func(*admin.DoctorReport)) {
	ar := admin.DoctorReport{Checks: r.checks, AllOK: r.allOK}
	fn(&ar)
	r.checks = ar.Checks
	r.allOK = ar.AllOK
}

func (r *doctorReport) record(name string, ok bool, detail string) {
	r.withAdmin(func(ar *admin.DoctorReport) { ar.Record(name, ok, detail) })
}

func (r *doctorReport) checkSandbox(ctx context.Context) {
	r.withAdmin(func(ar *admin.DoctorReport) { ar.CheckSandbox(ctx) })
}

func (r *doctorReport) checkLandlock() {
	r.withAdmin(func(ar *admin.DoctorReport) { ar.CheckLandlock() })
}

func (r *doctorReport) checkSecrets(cfg *config.Config) {
	r.withAdmin(func(ar *admin.DoctorReport) { ar.CheckSecrets(cfg) })
}

func (r *doctorReport) checkAuditKeys(cfg *config.Config) {
	r.withAdmin(func(ar *admin.DoctorReport) { ar.CheckAuditKeys(cfg) })
}

func (r *doctorReport) checkDetector(cfg *config.Config) {
	r.withAdmin(func(ar *admin.DoctorReport) { ar.CheckDetector(cfg) })
}
