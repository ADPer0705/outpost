//go:build linux

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
)

// ============================================================================
// cgroup v2 limits
// ============================================================================

var (
	cgroupOnce    sync.Once
	cgroupPath    string
	cgroupEnvPath string
	cgroupErr     error
)

// cgroupAvailable returns the systemd-run and env paths when memory and PID
// limits can be enforced. The probe is cached because it runs once during
// preflight and again when a server actually needs the wrapper.
func cgroupAvailable() (string, string, error) {
	cgroupOnce.Do(func() {
		cgroupPath, cgroupEnvPath, cgroupErr = probeCgroup()
	})
	return cgroupPath, cgroupEnvPath, cgroupErr
}

func probeCgroup() (string, string, error) {
	path, err := exec.LookPath("systemd-run")
	if err != nil {
		return "", "", fmt.Errorf("memory_mb and processes require systemd-run and cgroup v2")
	}
	envPath, err := exec.LookPath("env")
	if err != nil {
		return "", "", fmt.Errorf("memory_mb and processes require env in PATH")
	}
	controllers, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil || !strings.Contains(string(controllers), "memory") || !strings.Contains(string(controllers), "pids") {
		return "", "", fmt.Errorf("memory_mb and processes require cgroup v2 with memory and pids controllers")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path,
		"--user", "--scope", "--quiet", "--collect",
		"--property=MemoryMax=67108864",
		"--property=TasksMax=16",
		"--", "/bin/true",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "", "", fmt.Errorf("systemd user cgroup probe timed out")
		}
		return "", "", fmt.Errorf("systemd user cgroup probe failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return path, envPath, nil
}

func needsCgroup(limits config.SandboxLimits) bool {
	return limits.MemoryMB > 0 || limits.Processes > 0
}

// cgroupCommand wraps a command in a transient systemd user scope. The scope
// enforces memory and PID limits for the whole sandbox process tree.
//
// systemd-run needs the host user-manager environment, while the sandboxed
// server needs the sanitized environment. The inner env -i separates the two.
func cgroupCommand(systemdRun, envPath string, argv []string, sandboxEnv []string, limits config.SandboxLimits) *exec.Cmd {
	args := []string{"--user", "--scope", "--quiet", "--collect"}
	if limits.MemoryMB > 0 {
		args = append(args,
			"--property=MemoryMax="+strconv.FormatInt(limits.MemoryMB<<20, 10),
			"--property=MemorySwapMax=0",
		)
	}
	if limits.Processes > 0 {
		args = append(args, "--property=TasksMax="+strconv.FormatInt(limits.Processes, 10))
	}
	args = append(args, "--", envPath, "-i")
	args = append(args, sandboxEnv...)
	args = append(args, argv...)
	return exec.Command(systemdRun, args...)
}
