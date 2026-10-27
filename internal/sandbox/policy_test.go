package sandbox

import (
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestEffectiveMergesGlobalAndServer(t *testing.T) {
	server := &config.Server{
		Transport: config.TransportStdio,
		Sandbox: &config.Sandbox{
			Network: config.SandboxNetworkHost,
			Env:     config.SandboxEnv{Inherit: []string{"CUSTOM"}},
			Read:    []string{"/tmp/read"},
			Limits:  config.SandboxLimits{MemoryMB: 256},
		},
	}
	got := EffectiveFrom(config.Sandbox{
		Mode:    config.SandboxModeEnforce,
		Network: config.SandboxNetworkNone,
		Env:     config.SandboxEnv{Inherit: []string{"LANG", "CUSTOM"}},
		Limits:  config.SandboxLimits{CPUSeconds: 30, OpenFiles: 123},
	}, server)
	if got.Mode != config.SandboxModeEnforce || got.Network != config.SandboxNetworkHost {
		t.Fatalf("mode/network = %+v", got)
	}
	if got.Limits.CPUSeconds != 30 || got.Limits.MemoryMB != 256 || got.Limits.OpenFiles != 123 {
		t.Fatalf("limits = %+v", got.Limits)
	}
	if strings.Join(got.Inherit, ",") != "LANG,CUSTOM" {
		t.Fatalf("inherit = %v", got.Inherit)
	}
}
