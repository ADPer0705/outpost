// Package sandbox provides the OS-level isolation layer for stdio MCP
// servers. On Linux it runs each server under Bubblewrap with a private mount,
// PID, IPC, UTS and network namespace, then applies Landlock, seccomp, rlimits
// and a sanitized environment before executing the server.
//
// The package is deliberately fail-closed: an enabled sandbox that cannot be
// constructed returns an error, and callers must never fall back to launching
// the server on the host.
package sandbox

import (
	"errors"
	"fmt"
	"log/slog"
	"os/exec"

	"github.com/ADPer0705/outpost/internal/config"
)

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
	Root           bool   `json:"root"`
	ProbeError     string `json:"probeError,omitempty"`
}

// EffectiveConfig is the merged sandbox policy for one server.
type EffectiveConfig struct {
	Mode    string
	Network string
	Inherit []string
	Read    []string
	Write   []string
	Limits  config.SandboxLimits
}

// Effective merges the global policy with a server override. Empty server
// values inherit from the global policy.
func Effective(c *config.Config, s *config.Server) EffectiveConfig {
	var global config.Sandbox
	if c != nil {
		global = c.Sandbox
	}
	return EffectiveFrom(global, s)
}

// EffectiveFrom is Effective with an explicit global policy.
func EffectiveFrom(global config.Sandbox, s *config.Server) EffectiveConfig {
	mode := global.Mode
	network := global.Network
	limits := global.Limits
	inherit := append([]string(nil), global.Env.Inherit...)
	var read, write []string
	if s != nil {
		if s.Sandbox != nil {
			if s.Sandbox.Mode != "" {
				mode = s.Sandbox.Mode
			}
			if s.Sandbox.Network != "" {
				network = s.Sandbox.Network
			}
			inherit = append(inherit, s.Sandbox.Env.Inherit...)
			read = append(read, s.Sandbox.Read...)
			write = append(write, s.Sandbox.Write...)
			limits = mergeLimits(limits, s.Sandbox.Limits)
		}
	}
	if mode == "" {
		mode = config.SandboxModeEnforce
	}
	if network == "" {
		network = config.SandboxNetworkNone
	}
	if limits.OpenFiles == 0 {
		limits.OpenFiles = config.DefaultSandboxOpenFiles
	}
	return EffectiveConfig{
		Mode:    mode,
		Network: network,
		Inherit: dedupeStrings(inherit),
		Read:    append([]string(nil), read...),
		Write:   append([]string(nil), write...),
		Limits:  limits,
	}
}

func mergeLimits(base, override config.SandboxLimits) config.SandboxLimits {
	if override.CPUSeconds != 0 {
		base.CPUSeconds = override.CPUSeconds
	}
	if override.FileSizeMB != 0 {
		base.FileSizeMB = override.FileSizeMB
	}
	if override.OpenFiles != 0 {
		base.OpenFiles = override.OpenFiles
	}
	if override.MemoryMB != 0 {
		base.MemoryMB = override.MemoryMB
	}
	if override.Processes != 0 {
		base.Processes = override.Processes
	}
	return base
}

func dedupeStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// Enabled reports whether a stdio server runs with the sandbox enforced.
func Enabled(c *config.Config, s *config.Server) bool {
	if s == nil {
		return false
	}
	if s.Transport != "" && s.Transport != config.TransportStdio {
		return false
	}
	return Effective(c, s).Mode == config.SandboxModeEnforce
}

// AnyEnabled reports whether any enabled stdio upstream requires the sandbox.
func AnyEnabled(c *config.Config) bool {
	if c == nil {
		return false
	}
	for name := range c.Servers {
		s := c.Servers[name]
		if s == nil || !s.Enabled {
			continue
		}
		if Enabled(c, s) {
			return true
		}
	}
	return false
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
