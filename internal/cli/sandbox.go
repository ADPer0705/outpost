// ============================================================================
// File: sandbox.go
// Purpose: Implement "outpost sandbox check" host diagnostics.
// ============================================================================

package cli

import (
	"encoding/json"
	"fmt"

	"github.com/ADPer0705/outpost/internal/sandbox"
)

// sandboxCommands is the subcommand registry for "outpost sandbox".
var sandboxCommands = []subcommand{
	{
		name:    "check",
		summary: "verify the host sandbox prerequisites",
		usage:   "outpost sandbox check [--json]",
		run:     (*App).sandboxCheck,
	},
}

// sandbox dispatches "outpost sandbox" subcommands.
func (a *App) sandbox(args []string) error {
	return a.runSubcommands("sandbox", args, sandboxCommands)
}

type sandboxCheckResult struct {
	Status sandbox.HostStatus `json:"status"`
	Error  string             `json:"error,omitempty"`
}

// sandboxCheck runs the same probe used at startup and prints its details.
func (a *App) sandboxCheck(args []string) error {
	fs := newFlagSet("sandbox check")
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	if err := parseFlags(fs, args, "outpost sandbox check [--json]"); err != nil {
		return err
	}
	status, probeErr := sandbox.Preflight()
	if *asJSON {
		result := sandboxCheckResult{Status: status}
		if probeErr != nil {
			result.Error = probeErr.Error()
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return err
		}
		if probeErr != nil {
			return fmt.Errorf("sandbox unavailable: %w", probeErr)
		}
		return nil
	}

	fmt.Fprintf(a.out, "platform: %s/%s\n", status.OS, status.Arch)
	if status.Kernel != "" {
		fmt.Fprintf(a.out, "kernel: %s\n", status.Kernel)
	}
	if status.Root {
		fmt.Fprintln(a.out, "root: yes (the sandbox requires an unprivileged user)")
	}
	if status.BwrapPath != "" {
		fmt.Fprintf(a.out, "bubblewrap: %s (%s)\n", status.BwrapVersion, status.BwrapPath)
	} else if !status.Root {
		fmt.Fprintln(a.out, "bubblewrap: not found")
	}
	fmt.Fprintf(a.out, "user namespaces: %s\n", okLabel(status.UserNamespaces))
	fmt.Fprintf(a.out, "seccomp: %s\n", okLabel(status.Seccomp))
	if status.LandlockABI > 0 {
		fmt.Fprintf(a.out, "landlock: ABI %d (%s)\n", status.LandlockABI, enabledLabel(status.Landlock))
	} else {
		fmt.Fprintln(a.out, "landlock: unavailable (Bubblewrap remains the primary boundary)")
	}
	if status.AppArmorUserns {
		fmt.Fprintln(a.out, "apparmor userns restriction: enabled")
	}
	if probeErr != nil {
		fmt.Fprintf(a.out, "sandbox probe: FAILED\n")
		if status.ProbeError != "" {
			fmt.Fprintf(a.out, "error: %s\n", status.ProbeError)
		}
		return fmt.Errorf("sandbox unavailable: %w", probeErr)
	}
	fmt.Fprintln(a.out, "sandbox probe: ok")
	return nil
}

func okLabel(ok bool) string {
	if ok {
		return "ok"
	}
	return "unavailable"
}

func enabledLabel(enabled bool) string {
	if enabled {
		return "hardening enabled"
	}
	return "available, not used"
}
