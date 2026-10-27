package sandbox

import (
	"errors"
	"fmt"
	"log/slog"
	"os/exec"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// Constants
// ============================================================================

// Helper argument names. They are hidden implementation details, not CLI
// commands, and are dispatched before normal CLI parsing.
const (
	HelperExec  = "__sandbox-exec"
	HelperProbe = "__sandbox-probe"

	// MinBubblewrap is the oldest Bubblewrap release whose namespace and mount
	// behavior Outpost relies on.
	MinBubblewrap = "0.6.1"
)

// ErrUnsupported means the current platform cannot provide the mandatory
// sandbox boundary.
var ErrUnsupported = errors.New("stdio sandboxing is not supported on this platform")

// ============================================================================
// Public types
// ============================================================================

// HostStatus describes the result of the sandbox preflight.
type HostStatus struct {
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Kernel         string `json:"kernel"`
	BwrapPath      string `json:"bwrapPath,omitempty"`
	BwrapVersion   string `json:"bwrapVersion,omitempty"`
	UserNamespaces bool   `json:"userNamespaces"`
	Seccomp        bool   `json:"seccomp"`
	LandlockABI    int    `json:"landlockABI,omitempty"`
	Landlock       bool   `json:"landlock"`
	AppArmorUserns bool   `json:"appArmorUserns"`
	Cgroup         bool   `json:"cgroup"`
	CgroupError    string `json:"cgroupError,omitempty"`
	Root           bool   `json:"root"`
	ProbeError     string `json:"probeError,omitempty"`
}

// CommandOptions describes one sandboxed server launch.
type CommandOptions struct {
	Name       string
	Server     config.Server
	Global     config.Sandbox
	ConfigPath string
	// ExtraEnv is the resolved server environment, including credentials. It is
	// applied after the sanitized host environment and is never written to the
	// policy file or Bubblewrap argv.
	ExtraEnv map[string]string
	// StripEnv lists environment variable names that must not be inherited from
	// the host. Callers pass the names of declared credential sources here.
	StripEnv []string
	Logger   *slog.Logger
}

// ============================================================================
// Public API
// ============================================================================

// Command builds a Bubblewrap launch for a stdio server. The returned cleanup
// function removes the private policy directory and must be called when the
// command exits or the connection closes.
func Command(opts CommandOptions) (*exec.Cmd, func(), error) {
	if opts.Name == "" {
		return nil, nil, fmt.Errorf("sandbox: server name is required")
	}
	if opts.Server.Transport != "" && opts.Server.Transport != config.TransportStdio {
		return nil, nil, fmt.Errorf("sandbox: server %q is not a stdio server", opts.Name)
	}
	return commandPlatform(opts)
}

// Preflight verifies that this host can safely run the mandatory sandbox. It
// executes a short probe under Bubblewrap, including the same seccomp and
// Landlock setup used for real servers.
func Preflight() (HostStatus, error) {
	return preflightPlatform()
}

// HelperMain dispatches the hidden helper entry points before CLI startup. It
// returns handled=false for ordinary invocations.
func HelperMain(args []string) (handled bool, code int) {
	if len(args) == 0 {
		return false, 0
	}
	switch args[0] {
	case HelperExec, HelperProbe:
		return true, helperMainPlatform(args)
	default:
		return false, 0
	}
}
