//go:build linux

package sandbox

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestCgroupCommand(t *testing.T) {
	cmd := cgroupCommand("/usr/bin/systemd-run", "/usr/bin/env",
		[]string{"/usr/bin/bwrap", "--version"},
		[]string{"PATH=/usr/bin", "HOME=/home/sandbox"},
		config.SandboxLimits{MemoryMB: 512, Processes: 64},
	)
	args := strings.Join(cmd.Args, " ")
	for _, want := range []string{
		"/usr/bin/systemd-run --user --scope --quiet --collect",
		"--property=MemoryMax=" + strconv.FormatInt(512<<20, 10),
		"--property=MemorySwapMax=0",
		"--property=TasksMax=64",
		"-- /usr/bin/env -i PATH=/usr/bin HOME=/home/sandbox /usr/bin/bwrap --version",
	} {
		if !strings.Contains(args, want) {
			t.Fatalf("cgroup args %q do not contain %q", args, want)
		}
	}
}

func TestCgroupCommandRuns(t *testing.T) {
	systemdRun, envPath, err := cgroupAvailable()
	if err != nil {
		t.Skipf("cgroup unavailable: %v", err)
	}
	cmd := cgroupCommand(systemdRun, envPath,
		[]string{"/bin/sh", "-c", `test "$HOME" = /home/sandbox && echo ok`},
		[]string{"HOME=/home/sandbox", "PATH=/usr/bin:/bin"},
		config.SandboxLimits{MemoryMB: 64},
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cgroup command failed: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "ok") {
		t.Fatalf("cgroup command output = %q", out)
	}
}

func TestNeedsCgroup(t *testing.T) {
	if needsCgroup(config.SandboxLimits{}) {
		t.Fatal("empty limits requested cgroup")
	}
	if !needsCgroup(config.SandboxLimits{MemoryMB: 1}) {
		t.Fatal("memory limit did not request cgroup")
	}
	if !needsCgroup(config.SandboxLimits{Processes: 1}) {
		t.Fatal("process limit did not request cgroup")
	}
}
