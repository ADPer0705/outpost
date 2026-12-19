package cli

import (
	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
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

// newAdminService builds an [admin.Service] bound to the current CLI global
// flags.
func newAdminService(cmd *cobra.Command) *admin.Service {
	explicitSock := cmd != nil && cmd.Flags().Changed("socket")
	return admin.NewService(GlobalOpts.ConfigPath, GlobalOpts.SocketPath, explicitSock, "")
}

// newAdminServiceWithSocket resolves the control socket via [resolveSocketPath]
// (preserving explicit `--config` validation errors) and returns an
// [admin.Service]. When forceExplicitSock is true, live-only RPCs fail instead
// of falling back offline when the daemon is unreachable.
func newAdminServiceWithSocket(cmd *cobra.Command, forceExplicitSock bool) (*admin.Service, error) {
	sock, err := resolveSocketPath(cmd)
	if err != nil {
		return nil, err
	}
	explicitSock := forceExplicitSock || (cmd != nil && cmd.Flags().Changed("socket"))
	return admin.NewService(GlobalOpts.ConfigPath, sock, explicitSock, ""), nil
}

// isDaemonUnreachableError reports whether err from [control.Client] reflects
// a local Unix socket dial failure rather than an HTTP error returned by a
// running daemon.
func isDaemonUnreachableError(err error) bool {
	return (*admin.Service)(nil).IsDaemonUnreachable(err)
}

// newCriticalFindings returns every CRITICAL finding in after that exceeds the
// count of matching findings in before.
func newCriticalFindings(before, after []preflight.Finding) []preflight.Finding {
	return admin.NewCriticalFindings(before, after)
}

// formatCriticalFindingsError formats non-accepted CRITICAL findings into a
// bulleted error prefixed with prefix.
func formatCriticalFindingsError(prefix string, findings []preflight.Finding) error {
	return admin.FormatCriticalFindingsError(prefix, findings)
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
	res, err := newAdminService(cmd).ApplyConfigChange(noReload, mutate)
	return applyResult{Reloaded: res.Reloaded}, err
}

// tryReloadDaemon resolves the daemon socket and issues a reload request,
// ignoring unreachable-socket errors unless --socket/-s was explicitly set.
func tryReloadDaemon(cmd *cobra.Command) (bool, error) {
	svc, err := newAdminServiceWithSocket(cmd, false)
	if err != nil {
		return false, err
	}
	return svc.TryReloadDaemon()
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
