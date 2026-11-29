//go:build !linux

package sandbox

import (
	"fmt"
	"os"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
)

const (
	// ContainerShimPath is the fixed read-only mount path inside `bwrap` on
	// Linux for the Outpost shim binary (`/.outpost-exec`).
	ContainerShimPath = "/.outpost-exec"
	// ContainerEgressSockPath is the fixed read-only mount path inside `bwrap`
	// on Linux for the host [EgressProxy] Unix domain socket.
	ContainerEgressSockPath = "/.outpost-egress.sock"
)

// LandlockABIVersion reports 0 on non-Linux hosts where Landlock is unavailable.
func LandlockABIVersion() int {
	return 0
}

// Manager is a non-Linux stub matching the Linux [Manager] (`transport.SandboxHook`)
// API so callers such as `internal/daemon` and `internal/cli` compile cleanly on
// non-Linux platforms.
type Manager struct{}

// NewManager returns a stub [Manager] on non-Linux platforms.
func NewManager(_ *audit.Logger) *Manager {
	return &Manager{}
}

// SetShimExecutable is a no-op stub on non-Linux platforms.
func (m *Manager) SetShimExecutable(_ string) {}

// PrepareCommand returns an unsupported-OS error on non-Linux hosts because
// Bubblewrap (`bwrap`), seccomp-BPF, and Landlock are Linux-only.
func (m *Manager) PrepareCommand(_ string, _ config.UpstreamConfig) (
	[]string,
	[]*os.File,
	map[string]string,
	func(cmd string, args []string) (string, []string),
	func(),
	error,
) {
	return nil, nil, nil, nil, nil, fmt.Errorf("linux bwrap sandbox is unsupported on this operating system")
}

// RunShim returns an unsupported-OS error on non-Linux hosts.
func RunShim(_ []string) error {
	return fmt.Errorf("linux sandbox shim is unsupported on this operating system")
}
