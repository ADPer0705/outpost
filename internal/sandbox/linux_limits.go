//go:build linux

package sandbox

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// ============================================================================
// Resource limits
// ============================================================================

// applyLimits applies the configured rlimits. Both the soft and hard limits are
// set so the server cannot raise its own soft limit back to the host default.
// Core dumps are always disabled so a crashed server cannot write memory
// containing credentials to the workspace.
func applyLimits(limits policyLimits) error {
	if err := setLimit(unix.RLIMIT_CORE, 0); err != nil {
		return err
	}
	openFiles := limits.OpenFiles
	if openFiles == 0 {
		openFiles = 4096
	}
	values := []struct {
		resource int
		value    int64
		scale    int64
		name     string
	}{
		{unix.RLIMIT_NOFILE, openFiles, 1, "open_files"},
		{unix.RLIMIT_CPU, limits.CPUSeconds, 1, "cpu_seconds"},
		{unix.RLIMIT_FSIZE, limits.FileSizeMB, 1 << 20, "file_size_mb"},
		{unix.RLIMIT_AS, limits.MemoryMB, 1 << 20, "memory_mb"},
		{unix.RLIMIT_NPROC, limits.Processes, 1, "processes"},
	}
	for _, item := range values {
		if item.value == 0 {
			continue
		}
		value := item.value * item.scale
		if err := setLimit(item.resource, uint64(value)); err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
	}
	return nil
}

func setLimit(resource int, value uint64) error {
	var current unix.Rlimit
	if err := unix.Getrlimit(resource, &current); err != nil {
		return fmt.Errorf("getrlimit: %w", err)
	}
	if current.Max != unix.RLIM_INFINITY && value > current.Max {
		value = current.Max
	}
	next := unix.Rlimit{Cur: value, Max: value}
	if err := unix.Setrlimit(resource, &next); err != nil {
		return fmt.Errorf("setrlimit: %w", err)
	}
	return nil
}
