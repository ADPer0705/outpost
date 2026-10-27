package sandbox

import "github.com/ADPer0705/outpost/internal/config"

// ============================================================================
// Effective policy
// ============================================================================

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
	if limits.TmpfsMB == 0 {
		limits.TmpfsMB = config.DefaultSandboxTmpfsMB
	}
	if limits.ShmMB == 0 {
		limits.ShmMB = config.DefaultSandboxShmMB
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
	if override.TmpfsMB != 0 {
		base.TmpfsMB = override.TmpfsMB
	}
	if override.ShmMB != 0 {
		base.ShmMB = override.ShmMB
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

// ============================================================================
// Predicates
// ============================================================================

// enabled reports whether a stdio server runs with the sandbox enforced.
func enabled(c *config.Config, s *config.Server) bool {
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
		if enabled(c, s) {
			return true
		}
	}
	return false
}
