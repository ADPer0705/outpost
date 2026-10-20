//go:build unix

package upstream

import (
	"os/exec"
	"syscall"
)

// configureCommand puts the child in its own process group so Outpost can
// terminate grandchildren it spawned.
func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup terminates any surviving children in the child's process
// group. The SDK has already attempted graceful termination of the direct
// child by the time this runs.
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
