package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/spf13/cobra"
)

// =============================================================================
// Types & helpers
// =============================================================================

// applyResult reports whether [applyConfigChange] triggered a live daemon
// reload after persisting the updated configuration.
type applyResult struct {
	Reloaded bool
}

// criticalFindingKey uniquely identifies a non-accepted CRITICAL preflight
// finding when comparing pre- and post-mutation audit results.
type criticalFindingKey struct {
	code    string
	target  string
	message string
}

// isDaemonUnreachableError reports whether err from [control.Client] reflects
// a local Unix socket dial failure rather than an HTTP error returned by a
// running daemon. Used by [applyConfigChange], [newUpstreamCmd], and
// [newTOFUCmd].
func isDaemonUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}

// newCriticalFindings returns every CRITICAL finding in after that exceeds the
// count of matching findings in before so pre-existing issues do not lock users
// out of unrelated config edits.
func newCriticalFindings(before, after []preflight.Finding) []preflight.Finding {
	counts := make(map[criticalFindingKey]int)
	for _, f := range before {
		if f.Severity == preflight.SeverityCritical && !f.Accepted {
			k := criticalFindingKey{code: f.Code, target: f.Target, message: f.Message}
			counts[k]++
		}
	}
	var added []preflight.Finding
	for _, f := range after {
		if f.Severity != preflight.SeverityCritical || f.Accepted {
			continue
		}
		k := criticalFindingKey{code: f.Code, target: f.Target, message: f.Message}
		if counts[k] > 0 {
			counts[k]--
			continue
		}
		added = append(added, f)
	}
	return added
}

// formatCriticalFindingsError formats non-accepted CRITICAL findings into a
// bulleted error prefixed with prefix.
func formatCriticalFindingsError(prefix string, findings []preflight.Finding) error {
	lines := make([]string, 0, len(findings))
	for _, f := range findings {
		lines = append(lines, fmt.Sprintf("%s (%s): %s", f.Code, f.Target, f.Message))
	}
	return fmt.Errorf("%s:\n  - %s", prefix, strings.Join(lines, "\n  - "))
}

// =============================================================================
// Config mutation orchestrator
// =============================================================================

// applyConfigChange serializes a config mutation under [config.WithLock],
// blocks new CRITICAL preflight findings when StrictAuditBoot is enabled,
// saves via [config.Save], and reloads a live daemon unless noReload is set.
func applyConfigChange(
	cmd *cobra.Command,
	noReload bool,
	mutate func(*config.Config) error,
) (applyResult, error) {
	var res applyResult
	if err := config.WithLock(GlobalOpts.ConfigPath, func() error {
		cfg, err := config.Load(GlobalOpts.ConfigPath)
		if err != nil {
			return err
		}
		before := preflight.CheckConfig(cfg)
		if err := mutate(cfg); err != nil {
			return err
		}
		if cfg.Security.StrictAuditBoot {
			added := newCriticalFindings(before, preflight.CheckConfig(cfg))
			if len(added) > 0 {
				return formatCriticalFindingsError(
					"refusing to save config (new CRITICAL findings under strict_audit_boot)",
					added,
				)
			}
		}
		return config.Save(GlobalOpts.ConfigPath, cfg)
	}); err != nil {
		return res, err
	}

	if noReload {
		return res, nil
	}
	reloaded, err := tryReloadDaemon(cmd)
	res.Reloaded = reloaded
	if err != nil {
		return res, fmt.Errorf("config saved, but live reload failed: %w", err)
	}
	return res, nil
}

// tryReloadDaemon resolves the daemon socket and issues a reload request,
// ignoring unreachable-socket errors unless --socket/-s was explicitly set.
func tryReloadDaemon(cmd *cobra.Command) (bool, error) {
	sock, err := resolveSocketPath(cmd)
	if err != nil {
		return false, err
	}
	client := control.NewClient(sock)
	defer client.Close()
	err = client.Reload()
	if err == nil {
		return true, nil
	}
	explicitSock := cmd != nil && cmd.Flags().Changed("socket")
	if !explicitSock && isDaemonUnreachableError(err) {
		return false, nil
	}
	return false, err
}

// printReloadNote writes a human-readable reload status line to cmd after a
// config-mutating subcommand completes.
func printReloadNote(cmd *cobra.Command, noReload, reloaded bool) {
	if noReload {
		cmd.Println("Saved config (skipped live reload; run 'outpost reload' to apply).")
		return
	}
	if reloaded {
		cmd.Println("Reloaded running daemon.")
		return
	}
	cmd.Println("Saved config (will apply on next 'outpost serve').")
}
