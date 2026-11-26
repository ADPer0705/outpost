//go:build !linux

package sandbox

import (
	"fmt"
	"os"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
)

const (
	ContainerShimPath       = "/.outpost-exec"
	ContainerEgressSockPath = "/.outpost-egress.sock"
)

// LandlockABIVersion reports 0 on non-Linux hosts.
func LandlockABIVersion() int {
	return 0
}

// Manager is a non-Linux stub matching the Linux sandbox.Manager API.
type Manager struct{}

func NewManager(_ *audit.Logger) *Manager {
	return &Manager{}
}

func (m *Manager) SetShimExecutable(_ string) {}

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

// RunShim returns an unsupported error outside Linux.
func RunShim(_ []string) error {
	return fmt.Errorf("linux sandbox shim is unsupported on this operating system")
}
